#!/usr/bin/env bash
# Runs tailgate under the systemd unit in docs/deploying.md with its token key
# as an encrypted credential, and checks that it reads the key across a
# restart and that no other user can. Needs root and systemd as PID 1.
set -euo pipefail

binary=${1:?usage: systemd-smoke.sh <tailgate binary>}
docs="$(dirname "$0")/../docs/deploying.md"

install --mode=0755 "$binary" /usr/local/bin/tailgate
id tailgate >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin tailgate

install --directory --mode=0700 --owner=tailgate --group=tailgate /etc/tailgate
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -keyout /etc/tailgate/key.pem -out /etc/tailgate/cert.pem 2>/dev/null
chown tailgate:tailgate /etc/tailgate/key.pem /etc/tailgate/cert.pem
chmod 0600 /etc/tailgate/key.pem /etc/tailgate/cert.pem

install --mode=0600 --owner=tailgate --group=tailgate /dev/stdin /etc/tailgate.hujson <<'EOF'
{
  "node": { "state_dir": "/var/lib/tailgate" },
  "ingress": {
    "mode": "tls",
    "public_url": "https://localhost:8443",
    "listen": "127.0.0.1:8443",
    "cert_file": "/etc/tailgate/cert.pem",
    "key_file": "/etc/tailgate/key.pem",
  },
  "consent": {
    "identity": "passkey",
    "people": [{ "id": "1", "email": "smoke@example.com", "name": "Smoke" }],
  },
  "upstreams": [{ "name": "echo", "transport": "http", "url": "http://127.0.0.1:9/mcp" }],
  "policy": [{ "upstream": "echo", "allow": [{ "sub": "1" }] }],
}
EOF

mkdir --parents /etc/credstore.encrypted
head --bytes=32 /dev/urandom | systemd-creds encrypt --with-key=host --name=tailgate-token-key - /etc/credstore.encrypted/tailgate-token-key

# The unit is the documented one, so the docs can't drift from what runs.
awk '/^systemd:$/ {found=1} found && /^```ini$/ {inside=1; next} inside && /^```$/ {exit} inside' "$docs" >/etc/systemd/system/tailgate.service
grep --quiet '^LoadCredentialEncrypted=tailgate-token-key$' /etc/systemd/system/tailgate.service
systemctl daemon-reload

started() {
  local since=$1
  systemctl start tailgate
  for _ in $(seq 30); do
    curl --fail --silent --insecure https://localhost:8443/.well-known/oauth-authorization-server >/dev/null && break
    sleep 1
  done
  systemctl is-active --quiet tailgate
  journalctl --unit=tailgate --since "$since" --no-pager -o cat | tee /tmp/tailgate.log
  if grep --quiet 'token key unavailable' /tmp/tailgate.log; then
    echo "tailgate fell back to memory-only tokens" >&2
    exit 1
  fi
  grep --quiet '"key":"systemd credential"' /tmp/tailgate.log
}

since=$(date '+%Y-%m-%d %H:%M:%S')
started "$since"

if runuser --user=nobody -- cat /run/credentials/tailgate.service/tailgate-token-key >/dev/null 2>&1; then
  echo "another user read the decrypted token key" >&2
  exit 1
fi

systemctl stop tailgate
sleep 1
since=$(date '+%Y-%m-%d %H:%M:%S')
started "$since"
systemctl stop tailgate
echo "tailgate read its token key from the systemd credential on two starts"
