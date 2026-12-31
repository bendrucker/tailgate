#!/usr/bin/env bash
# Runs tailgate under the systemd unit in docs/deploying.md with its token key
# as an encrypted credential, and checks that it reads the key across a
# restart and that no other user can. With tpm2, the credential is also bound to
# an emulated TPM, and a different TPM must fail to decrypt it. Needs root and
# systemd as PID 1, and tpm2 needs swtpm and the tpm_vtpm_proxy module.
set -euo pipefail

binary=${1:?usage: systemd-smoke.sh <tailgate binary> [host|tpm2]}
docs="$(dirname "$0")/../docs/deploying.md"
credential=/etc/credstore.encrypted/tailgate-token-key

case ${2:-host} in
  host) key_flags=(--with-key=host) ;;
  tpm2) key_flags=(--with-key=host+tpm2 --tpm2-pcrs=) ;;
  *) echo "unknown key type $2" >&2; exit 2 ;;
esac
grep --quiet --fixed-strings -- "${key_flags[*]}" "$docs"

swtpm_dir=
stop_tpm() {
  [ -z "$swtpm_dir" ] && return
  kill "$(cat "$swtpm_dir/pid")"
  for _ in $(seq 50); do
    [ -e /dev/tpmrm0 ] || break
    sleep 0.1
  done
  rm --recursive --force "$swtpm_dir"
  swtpm_dir=
}
trap stop_tpm EXIT

# Each call attaches a TPM with its own new seed as /dev/tpmrm0.
start_tpm() {
  swtpm_dir=$(mktemp --directory)
  swtpm chardev --vtpm-proxy --tpm2 --tpmstate "dir=$swtpm_dir" --pid "file=$swtpm_dir/pid" --daemon
  for _ in $(seq 50); do
    [ -e /dev/tpmrm0 ] && return
    sleep 0.1
  done
  echo "the emulated TPM did not appear" >&2
  exit 1
}

if [ "${2:-host}" = tpm2 ]; then
  [ ! -e /dev/tpmrm0 ] || { echo "this machine already has a TPM" >&2; exit 1; }
  modprobe tpm_vtpm_proxy
  start_tpm
fi

install --mode=0755 "$binary" /usr/local/bin/tailgate
id tailgate >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin tailgate

install --directory --mode=0700 --owner=tailgate --group=tailgate /etc/tailgate
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -keyout /etc/tailgate/key.pem -out /etc/tailgate/cert.pem 2>/dev/null
chown tailgate:tailgate /etc/tailgate/key.pem /etc/tailgate/cert.pem
chmod 0600 /etc/tailgate/key.pem /etc/tailgate/cert.pem

cat >/etc/tailgate.hujson <<'EOF'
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
chown tailgate:tailgate /etc/tailgate.hujson
chmod 0600 /etc/tailgate.hujson

mkdir --parents /etc/credstore.encrypted
head --bytes=32 /dev/urandom | systemd-creds encrypt "${key_flags[@]}" --name=tailgate-token-key - "$credential"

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

if [ "${2:-host}" = tpm2 ]; then
  systemd-creds decrypt --name=tailgate-token-key "$credential" - >/dev/null
  stop_tpm
  start_tpm
  # Encrypting shows the new TPM works, so the refusal below is about the key.
  echo probe | systemd-creds encrypt "${key_flags[@]}" --name=probe - - >/dev/null
  if systemd-creds decrypt --name=tailgate-token-key "$credential" - >/dev/null; then
    echo "a different TPM decrypted the token key" >&2
    exit 1
  fi
  echo "a different TPM can't decrypt the token key"
fi
