# Deploying tailgate

## Installing

Each `v*` tag publishes `tailgate-darwin-arm64` and a `.sha256` to its GitHub release. The binary is built with cgo, signed as `dev.bendrucker.tailgate` under the hardened runtime, and carries GitHub build provenance. mise installs it as `tailgate`:

```toml
[tools."github:bendrucker/tailgate"]
version = "latest"
asset_pattern = "tailgate-darwin-arm64"
```

mise verifies the artifact attestation by default (`github.github_attestations`), which proves the repository but neither the workflow nor the ref it ran on. To require the release workflow at the tag you installed:

```sh
gh attestation verify "$(mise which tailgate)" \
  --repo bendrucker/tailgate \
  --signer-workflow bendrucker/tailgate/.github/workflows/release.yml \
  --source-ref refs/tags/<tag>
```

`--signer-workflow` checks the workflow file's path. The file that ran is the copy in the tagged commit, so `--source-ref` is what ties the binary to a tag whose source you can read. A tag can be moved. `--source-digest <commit SHA>` names the commit itself.

Releases are signed with a Developer ID Application certificate. The designated requirement, which keychain ACLs and socket servers check, names the team rather than the certificate, so every release passes, across certificate renewals too:

```sh
codesign -d -r - "$(mise which tailgate)"
# anchor apple generic and identifier "dev.bendrucker.tailgate" and certificate leaf[subject.OU] = "<TEAM_ID>"
```

`go install github.com/bendrucker/tailgate@latest` builds from source, but with only an ad-hoc signature, which fails that requirement.

### The Token Key

With `state_dir` set, tailgate creates a generic password in the default keychain on first start:

| Attribute | Value |
| --- | --- |
| Service | `dev.bendrucker.tailgate` |
| Account | the absolute `state_dir` |
| Label | `tailgate token key` |
| Keychain | login keychain under a LaunchAgent (must be unlocked), System keychain under a root LaunchDaemon |

Its access list trusts tailgate's designated requirement, and macOS binds it to the `teamid:` partition of the signing team, so later releases read it without a prompt and other processes, `security find-generic-password` included, are refused. A build without a team, ad hoc or self-signed, is bound to its own cdhash instead, and no other build can read the item. tailgate never prompts: if it can't read the item, it logs an error and keeps grants in memory for that run.

Deleting the item ends every persisted grant, because `tokens.json` no longer verifies and is moved aside. Deleting `tokens.json` alone does the same and keeps the key.

#### Linux

Linux doesn't offer a keychain that trusts one binary, so the boundary there is the user tailgate runs as. Give it a system user of its own and pass the key as a [systemd credential](https://systemd.io/CREDENTIALS/), encrypted under the host key, which only root can read. Create it once as root:

```sh
mkdir -p /etc/credstore.encrypted
head -c 32 /dev/urandom | systemd-creds encrypt --with-key=host --name=tailgate-token-key - /etc/credstore.encrypted/tailgate-token-key
```

On a machine with a TPM2, encrypt with `--with-key=host+tpm2 --tpm2-pcrs=` instead of `--with-key=host`. Decrypting then needs that machine's TPM as well as the host key, so a copy of the disk isn't enough. The empty `--tpm2-pcrs=` leaves out the boot state, which a firmware or Secure Boot update can change. If the TPM is cleared or replaced, create the credential again, which ends every persisted grant.

`LoadCredentialEncrypted=tailgate-token-key` in the unit, shown in [Running as a Service](#running-as-a-service), has systemd decrypt it on each start into the unit's `$CREDENTIALS_DIRECTORY`, readable by tailgate's user alone. When that file is present, tailgate reads the key from it instead of the keychain. The generation is in `state_dir/tokens.generation`, since a credential is read-only to the service.

Compared with the keychain:

- The host key is `/var/lib/systemd/credential.secret`, on the same machine. The encrypted file alone doesn't reveal the token key, but a disk image or a backup that includes both files does, unless the credential is bound to a TPM2.
- Any process running as tailgate's user, and root, can read the key. With a dedicated user, that is tailgate alone.
- The generation file is protected by file permissions, not the keychain. Restoring `tokens.json` and `tokens.generation` together from a backup restores that backup's grants, where the keychain would refuse them. Doing that takes tailgate's user or root.

A key that is missing, not 32 bytes, or readable by other users is logged and grants stay in memory for that run. Removing the credential and the unit line ends every persisted grant, as deleting the keychain item does.

### Gatekeeper

The release binary is not notarized. Installed by mise it runs as is, since Gatekeeper assesses only binaries marked `com.apple.quarantine` and mise doesn't set it. A browser download is quarantined and refused. Verify the attestation, then clear the attribute:

```sh
xattr -d com.apple.quarantine tailgate-darwin-arm64
```

### Release Signing Setup

The signing key lives in AWS Secrets Manager as `signing/developer-id`, shared by every repository that signs macOS releases. The `release` environment reads it through GitHub OIDC and holds no copy. Setup is one-time and attended.

1. Create the environment and restrict it to `v*` tags:

   ```sh
   gh api -X PUT repos/bendrucker/tailgate/environments/release \
     -F 'deployment_branch_policy[protected_branches]=false' \
     -F 'deployment_branch_policy[custom_branch_policies]=true'
   gh api -X POST repos/bendrucker/tailgate/environments/release/deployment-branch-policies \
     -f name='v*' -f type=tag
   ```

   The restriction is on the ref's name alone. Any workflow run on a `v*` tag passes it, and the workflow that runs is the copy in the tagged commit, so whoever can push a `v*` tag can read the key. The [repository settings](#release-repository-settings) decide who that is.

2. In [bendrucker/infrastructure](https://github.com/bendrucker/infrastructure), add `tailgate` to `signing_repositories` in `bootstrap/signing.tf` and apply. That lets the environment assume the role that reads the key, and sets its `AWS_ROLE_ARN` variable. The Signing Certificate section of `bootstrap/README.md` covers loading and renewing the certificate.

   Then name the certificate the workflow must find:

   ```sh
   gh variable set SIGNING_CERT_SHA1 --env release --repo bendrucker/tailgate --body <SHA-1>
   gh variable set SIGNING_TEAM_ID --env release --repo bendrucker/tailgate --body <TEAM_ID>
   ```

3. Run the release workflow on a tag. It refuses a p12 that doesn't hold the public `SIGNING_CERT_SHA1`, then checks that the signed binary's designated requirement and `TeamIdentifier` name `SIGNING_TEAM_ID`.

Renewing the certificate under the same team leaves the requirement and the partition unchanged, and needs a new `SIGNING_CERT_SHA1`. A keychain item created by a build from another team, or with none, stays unreadable to releases: delete it, after which every client consents again.

### Release Repository Settings

The signing key is as safe as `v*` tags are hard to push. The release depends on two settings:

| Setting | Requirement | Without it |
| --- | --- | --- |
| Tag ruleset | creating, updating, and deleting `v*` tags is restricted to the maintainer | anyone with write access, or an app token with it, tags a commit whose `release.yml` prints the key |
| Immutable releases | enabled | a published asset or its tag can be replaced |

The workflow adds two checks of its own. It fails a tag whose commit is not on `main`, and it never replaces an asset a release already holds. Both live in the workflow file, which a tag on another commit carries in whatever form its author chose, so they catch a mistake. Only the settings stop an attacker.

### If the Signing Key Is Compromised

Whoever holds the key can sign a binary that satisfies the designated requirement. Such a binary reads the [token key](#the-token-key) when run as tailgate's user and passes a Unix-socket server's peer check. Apple can revoke the certificate, but the requirement names the team, so it accepts the old certificate for as long as a check doesn't ask Apple about revocation. Refusing that certificate by its hash works without asking.

The maintainer:

1. Deletes the `signing` policy from the `macos-signing` role, which stops every repository from reading the key.
2. Finds how the key left: CloudTrail lists every read of the secret and the repository that made it.
3. Revokes the certificate with Apple, loads a new one and applies `bootstrap` as in [Release Signing Setup](#release-signing-setup), and publishes a release signed with it.
4. Publishes a security advisory naming both SHA-1 fingerprints and the last release known to be genuine.

An operator stops trusting the old certificate:

1. Install the release signed with the new certificate, verifying its attestation with `--source-ref`.
2. Delete the token key's keychain item. The new binary creates its own, and every client consents again and every passkey re-enrolls.

   ```sh
   security delete-generic-password -s dev.bendrucker.tailgate -a <state_dir>
   ```

   Under a root LaunchDaemon, run it with `sudo` and append `/Library/Keychains/System.keychain`.
3. Add `and ! certificate leaf = H"<old SHA-1>"` to the requirement in every [Unix-socket server](#unix-socket-upstreams) that checks tailgate's signature.
4. If a binary you can't attest ran on the host, treat the host as compromised: [rotate the node key](#node-key-rotation) and every credential in the config.

## Configuration

tailgate reads a [HuJSON](https://github.com/tailscale/hujson) file, the same format Tailscale ACL policies use. The loader rejects unknown fields, so a typo fails at startup instead of silently dropping config.

```jsonc
{
  "node": {
    "hostname": "tailgate",
    "tailnet": "example.ts.net",
    "state_dir": "/var/lib/tailgate",
    "port": 443,

    // Optional. Tagging moves the node's identity into policy and turns off
    // key expiry along with it. See Tailnet Prerequisites.
    // "tags": ["tag:tailgate"],
  },
  "upstreams": [
    { "name": "rex", "transport": "http", "url": "http://127.0.0.1:7298/mcp" },
    {
      // The server checks each connection's peer against tailgate's designated
      // requirement: anchor apple generic and identifier "dev.bendrucker.tailgate" and
      // certificate leaf[subject.OU] = "<TEAM_ID>"
      "name": "sqlite",
      "transport": "http",
      "url": "http://sqlite/mcp",
      "socket": "/Users/you/.local/state/sqlite-mcp/mcp.sock",
    },
    {
      "name": "files",
      "transport": "stdio",
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@2.5.0", "/srv/shared"],
      "max_children": 4,
      "max_total_children": 64,
      "idle_timeout": "5m",
    },
  ],
  "policy": [
    { "upstream": "rex", "allow": [ { "email": "you@example.com" } ] },
    { "upstream": "files", "allow": [ { "sub": "12345" } ] },
  ],

  // Optional. Serve on tailgate's own TLS listener instead of Funnel, with
  // no tailnet node. Needs the passkey consent profile below, and node then
  // holds only state_dir. See TLS Ingress.
  // "ingress": {
  //   "mode": "tls",
  //   "public_url": "https://mcp.example.com",
  //   "listen": ":8443",
  //   "proxy_protocol": ["203.0.113.4"],
  // },

  // Optional. Approve clients from any browser, signed in with a passkey,
  // instead of only from a tailnet device. See Public Consent.
  // "consent": {
  //   "identity": "passkey",
  //   "people": [{ "id": "12345", "email": "you@example.com", "name": "You" }],
  // },
}
```

| Field | Meaning |
| --- | --- |
| `node.port` | A port Funnel supports: 443, 8443, or 10000 |
| `ingress.mode` | `funnel`, the default, or `tls`. See [TLS Ingress](#tls-ingress) |
| `ingress.public_url` | The `https` origin clients reach tailgate at. Required under `tls`; under `funnel` it must be the joined node's name and port |
| `ingress.listen` | Under `tls`, the `host:port` tailgate binds |
| `ingress.cert_file`, `ingress.key_file` | Under `tls`, a certificate and owner-only key. Without them tailgate uses ACME |
| `ingress.acme_email` | Under `tls` with ACME, the contact address for the account |
| `ingress.proxy_protocol` | Under `tls`, relay addresses or prefixes that send a PROXY protocol v2 header |
| `upstreams[].name` | The path segment and the OAuth audience, so a token minted for `/mcp/rex` can't be replayed against `/mcp/files` |
| `upstreams[].socket` | Dials an HTTP upstream over that Unix-domain socket. `url` then supplies only the request path and `Host` header. See [Unix-Socket Upstreams](#unix-socket-upstreams) |
| `upstreams[].forward_user_id` | Tells an upstream which user is calling, as a hashed ID. See [Per-User Data](#per-user-data) |
| `upstreams[].forward_identity` | Tells an upstream the caller's subject and email. See [Per-User Data](#per-user-data) |
| `upstreams[].uid`, `upstreams[].gid` | Run a stdio upstream's children as that user and group. Set both, and run tailgate with the privilege to change uid. See [Auth Before Spawn](security.md#auth-before-spawn) |
| `consent.identity` | `tailnet+passkey`, the default, or `passkey`. See [Public Consent](#public-consent) |
| `consent.people` | Under `passkey`, who can sign in. `id` becomes the token's `sub` |
| `consent.grant_lifetime` | Under `passkey`, how long after approval a client can refresh before the person approves it again, as a Go duration of at least `1h`. `720h` (30 days) by default. |
| `consent.grant_idle_lifetime` | How long a client can go without refreshing before the person approves it again, as a Go duration from `2h` to `720h` (30 days), the default. Applies under both profiles. Under `passkey`, a grant ends at this or `consent.grant_lifetime`, whichever comes first. Changing it takes a restart, which applies it to grants already issued |
| `upstreams[].grant_idle_lifetime` | Overrides `consent.grant_idle_lifetime` for one upstream, which is what a grant covers. A reload applies it to each grant from its next refresh, and a restart to every grant |
| `policy` | Allow-only. An upstream with no rule is reachable by nobody, and every allow condition names a person by `sub` or `email`. See [Connecting Clients](#connecting-clients) |

The struct in [`internal/config/config.go`](../internal/config/config.go) is the schema for everything else.

## Public Consent

By default only a tailnet device can approve a client, since the tailnet says who is asking. With `"identity": "passkey"` under `consent`, any browser can, Funnel included: a person signs in with their tailgate passkey, and approving asks for it again. The profile needs `node.state_dir`, and each person in `consent.people` enrolls with a [`tailgate enroll`](#passkeys) link.

To keep a person's grants and any policy rule keyed on their `sub` when switching from the tailnet profile, set their `id` to their tailnet user ID, which the `sub` field of tailgate's consent log lines shows. Policy rules keyed on `email` match either way. A reload that changes `consent` is refused, so switching profile takes a restart.

## TLS Ingress

With `"mode": "tls"` under `ingress`, tailgate joins no tailnet and terminates TLS on `ingress.listen` itself. Put something in front that forwards TCP to that address without terminating TLS: a router port forward, or a TCP relay on a public host, such as an nginx `stream` block or HAProxy in `mode tcp`. `public_url` names the origin clients use, and a request for any other host is refused with `421`.

`tls` needs the `passkey` consent profile, because no connection arrives from the tailnet, and `node` then holds only `state_dir`. Leave `node.hostname`, `node.tailnet`, `node.port`, and `node.tags` unset.

Without `cert_file` and `key_file`, tailgate obtains a certificate from Let's Encrypt through TLS-ALPN-01, which accepts its subscriber agreement. The CA connects to port 443 of the `public_url` host, so that port must reach the listener. With your own files, tailgate picks up a renewed certificate within a minute of it changing.

A relay hides the client's address unless it sends one. List its address in `proxy_protocol` and turn on PROXY protocol version 2 there (`send-proxy-v2` in HAProxy, `proxy_protocol on` in an nginx `stream` server). A listed relay that sends no header within five seconds has the connection closed, so list only relays that send one.

Moving an existing install from Funnel to `tls` changes the passkey relying party, since passkeys are bound to the host. Each person re-enrolls once with a [`tailgate enroll`](#passkeys) code. Their grants are kept when their `consent.people` `id` matches their tailnet user ID, as [Public Consent](#public-consent) describes, but clients reauthorize, since every token's audience names the old host.

## Unix-Socket Upstreams

An HTTP upstream with `socket` set is dialed over that Unix-domain socket instead of TCP:

- The path must be absolute and at most 103 bytes, the limit of macOS's `sun_path`.
- The `url` must be `http`. Its host is sent only as the `Host` header.

tailgate does not authenticate the listener. Put the socket in a `0700` directory owned by the server's user, and run tailgate as that user, so no other user can stand in for the server.

The server can authenticate tailgate: on macOS, `getsockopt` with `LOCAL_PEERTOKEN` returns the connecting process's audit token, and `SecCodeCreateWithAuditToken` with `SecCodeCheckValidity` checks it against tailgate's designated requirement:

```text
anchor apple generic and identifier "dev.bendrucker.tailgate" and certificate leaf[subject.OU] = "<TEAM_ID>"
```

Get the filled-in requirement from [`codesign -d -r -`](#installing). Any release passes wherever it is installed, and a `go install` build fails. Record the requirement in a comment beside the upstream in the config.

## Per-User Data

An upstream can keep each user's data apart once it knows who is calling. These settings tell it. Each is off by default, works with either transport, and doesn't depend on the other:

| Setting | HTTP header | stdio variable | Value |
| --- | --- | --- | --- |
| `forward_user_id` | `X-Tailgate-User-Id` | `TAILGATE_USER_ID` | tailgate's ID for the user, a hash |
| `forward_identity` | `X-Tailgate-Subject` | `TAILGATE_SUBJECT` | the token's `sub` |
| | `X-Tailgate-Email` | `TAILGATE_EMAIL` | the user's login |
| | `X-Tailgate-Client-Id` | | the client's `client_id` |

The headers are on every HTTP request. tailgate sets the variables when it starts a stdio process, which serves a single user. Several of that user's clients can share the process, which is why it doesn't get a client ID.

Prefer `forward_user_id` unless the server needs to know who someone is. The server, or a wrapper that launches it, maps the ID to a directory or a database key:

```hujson
{
  "name": "notes",
  "transport": "stdio",
  "forward_user_id": true,
  "command": "/bin/sh",
  "args": ["-c", "umask 077; mkdir -p \"/srv/notes/$TAILGATE_USER_ID\" && exec mcp-notes --dir \"/srv/notes/$TAILGATE_USER_ID\""],
},
```

The ID separates data only as well as the server does. Every user's process for one upstream runs as the same uid, so a server that can be made to read outside its directory can read another user's. Launch it through a sandbox to enforce the split.

### User ID Format

The ID is 32 lowercase hex characters: the first 16 bytes of the SHA-256 of `tailgate-user-id:` followed by the user's `sub`. To compute one:

```sh
printf 'tailgate-user-id:%s' 12345 | sha256sum | cut -c1-32
# 924d3125c1061b3fac01411a0d3a3e73
```

The format is stable, and changing it would be a breaking release. An ID is the same across upstreams, clients, restarts, and hosts, and a change of email doesn't affect it. It changes only when the user's `sub` does, so keep `consent.people` `id` values fixed, and [carry them over](#public-consent) when switching consent profiles.

The hash doesn't use a secret key, since losing one would cut every user off from their stored data. It hides a `sub` from a server that doesn't already know it, but anyone who can guess a `sub` can confirm the guess. Under the `passkey` profile, don't use an email address as an `id`.

## Admin Page

An `admin` section serves a status page to the tailnet, where an admin can also revoke a user's grants and register a user's passkey:

```hujson
"admin": {
  "port": 8080,
  "people": ["you@example.com"],
},
```

The page listens at `https://<node fqdn>:<port>` on a tailnet-only listener under the node's own certificate. The port must differ from `node.port`, which Funnel serves to the internet. Each request is resolved with `WhoIs`, and a tagged node or a login missing from `people` gets `403`. Tailnet ACLs still decide which devices can connect to the port.

The page shows uptime, the consent profile, whether tokens are kept on disk, the last reload's outcome, each upstream with a reachability check, and the users: everyone `consent.people` names or holding a passkey or an active grant, and under the `tailnet+passkey` profile everyone else on the tailnet. A user's page lists their active grants, and revoking one ends its tokens and any request open under them, as revoking from `/grants` does. A revocation form must come from the page's own origin, and each one is logged with the admin's login. An HTTP upstream is checked by opening a connection to it, and a stdio upstream by finding its command on the `PATH`. The check doesn't send a request or start an MCP session.

An admin can register a passkey for a user from that user's page, with replace for a lost device. The admin first signs with their own tailgate passkey, then the browser creates the user's passkey on whatever authenticator is at hand, such as the user's phone over a QR code or a security key. A tailnet login identifies a device rather than the person at it. The admin's passkey keeps the page from being an easier way to enroll than the host's shell. An admin with no passkey enrolls with `tailgate enroll` first, and so does an admin who lost theirs. Each registration is logged as a warning with the admin's login and the user's.

The `admin` section is fixed for the life of the process, so a reload that changes it is refused.

## Tailnet Prerequisites

Grant the `funnel` node attribute to tailgate's node in the tailnet policy. Without it, Funnel fails at the public edge.

The node key, in `state_dir`, is the longest-lived credential: after the first join it replaces the auth key, and whoever reads it is tailgate on your tailnet. `node.tags` sets its lifetime and states the node's identity in the config instead of leaving it to the auth key.

| Node | Key lifetime | Identity in config |
| --- | --- | --- |
| Untagged | the tailnet's [key expiry](https://tailscale.com/kb/1028/key-expiry), six months by default, then offline until reauthenticated | no |
| Tagged | [no expiry by default](https://tailscale.com/docs/features/access-control/key-expiry): stays up, credential unbounded | yes |
| Untagged, expiry disabled by hand | unbounded | no (avoid) |

Prefer untagged with a scheduled [rejoin](#node-key-rotation). Tag when a rejoin is impractical, or a shared tailnet needs the identity more than the bound, and grant the tag in your tailnet policy so the control server lets the node adopt it.

The lifetime is one side of the choice. An untagged node is you on the tailnet: whoever reads its node key reaches whatever the tailnet policy lets you reach. tailgate itself opens no connection to a tailnet peer, so a tagged node whose tag the policy grants nothing outbound is the tighter option, at the cost of the unbounded key.

The tailnet policy also decides who can reach the node's port, and so the consent page and `/grants`. That includes the users of another tailnet the node is shared with. tailgate's own `policy` then decides which of them can approve a client for an upstream.

## Running as a Service

tailgate refuses to start if the config file or `state_dir` is readable by anyone but its owner, or owned by anyone but the user tailgate runs as or root. It also refuses a config file whose directory is writable by group or other, or owned by anyone else, since whoever can write there can replace the file.

| Path | Mode | Holds |
| --- | --- | --- |
| config file | `600` | every stdio upstream's credentials in `env` |
| `state_dir` | `700` | the node key, the TLS private key, and `tokens.json` |

`tsnet` creates a missing `state_dir` at `0700` but leaves an existing one as it is.

Run tailgate as a user that exists for it and owns both paths. The process faces the internet, and a stdio child without a `uid` runs as the same user. The exception is a stdio upstream with a [`uid` and `gid`](security.md#auth-before-spawn): changing a child's uid takes privilege, so that tailgate runs as root. Give every stdio upstream a `uid` there, since one without runs as root too.

tailgate logs to stderr. launchd discards it unless the job names a `StandardErrorPath`, and with it the line saying the [token key](#the-token-key) was unavailable. The log names every caller and client, so create the file owner-only. systemd keeps stderr in the journal.

[The Token Key](#the-token-key) covers a LaunchAgent, a root LaunchDaemon, and a systemd unit. Under any other arrangement, look for `token key unavailable` in the first start's log.

Set `TS_AUTHKEY` for the first start so the node joins unattended. Later starts reuse the node key. launchd sketch, as a LaunchDaemon:

```xml
<dict>
  <key>Label</key><string>com.bendrucker.tailgate</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/tailgate</string>
    <string>--config</string>
    <string>/etc/tailgate.hujson</string>
  </array>
  <key>UserName</key><string>_tailgate</string>
  <!-- 077: a plist integer is decimal. -->
  <key>Umask</key><integer>63</integer>
  <key>StandardErrorPath</key><string>/var/log/tailgate.log</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>TS_AUTHKEY</key><string>tskey-auth-...</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ExitTimeOut</key><integer>60</integer>
</dict>
```

systemd:

```ini
[Service]
ExecStart=/usr/local/bin/tailgate --config /etc/tailgate.hujson
ExecReload=/bin/kill -HUP $MAINPID
User=tailgate
UMask=0077
StateDirectory=tailgate
StateDirectoryMode=0700
LoadCredentialEncrypted=tailgate-token-key
EnvironmentFile=-/etc/tailgate.env
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=always
TimeoutStopSec=60
```

`StateDirectory=tailgate` matches `"state_dir": "/var/lib/tailgate"`. `LoadCredentialEncrypted=` loads the [token key](#linux).

A LaunchDaemon plist and a unit file are normally world-readable, and an auth key written in one is too. Either way of handling that works:

- Mint a single-use key with a short expiry and delete it from the plist once the node has joined. The node key in `state_dir` carries every later start.
- Keep the key out of the readable file. A plist can be `0600` and owned by root. A unit reads `TS_AUTHKEY=tskey-auth-...` from an `EnvironmentFile` that is `0600` and owned by root, and the leading `-` lets the unit start once the file is gone.

On `SIGINT` or `SIGTERM`, tailgate drains in-flight requests and SSE streams for up to 30 seconds, then waits up to 10 more for connections that never reached a transport. Keep the supervisor's kill timeout above 40 seconds.

## Reloading

`tailgate reload` reloads the config file without restarting the process. It asks over `state_dir/admin.sock`, which only tailgate's user on the host can open. When the reload is refused, it exits nonzero with the reason:

```sh
tailgate reload --config /etc/tailgate.hujson
```

Without `state_dir` there is no socket. `SIGHUP` does the same reload and reports only to the log:

```sh
launchctl kill SIGHUP system/com.bendrucker.tailgate
```

| What | On reload |
| --- | --- |
| Upstreams | rebuilt: added ones appear, removed ones answer `404` |
| Transports | replaced; old ones drain in the background for up to 30 seconds |
| `policy`, `favicon`, `log_level` | take effect on the next request |
| `node`, `ingress`, `consent` | fixed for the life of the process; a changed section refuses the reload |
| Tokens | survive |
| Sessions | end: a stateful client's next request answers `404`, the MCP signal to re-initialize |
| stdio children | of the previous configuration, terminated once their in-flight requests finish |

A file that fails to load or routes that fail to build also refuse the reload. Every refusal is logged with its reason, and the running configuration keeps serving.

To find a refusal before reloading, run `tailgate check --config <path>`. It loads the file, builds the ingress, which checks `state_dir` and loads certificate files, and builds the routes the way a start does. It binds no port and joins no tailnet, and exits nonzero with the reason. It can't compare `node`, `ingress`, and `consent` with the running process. `--json` prints `{path, valid, error, consent, upstreams}` for a script or an agent.

## Status

`tailgate status --config <path>` asks the running process over `state_dir/admin.sock` for what the [admin page](#admin-page) shows: version, host and port, consent profile, start time, whether grants persist, the latest reload and its refusal reason, each upstream's reachability, and each user's passkey and grant counts. The probe opens a connection to an HTTP upstream and looks up a stdio upstream's command. It doesn't send an MCP request or start a child. `--json` prints the report as one JSON object for a script or an agent.

It exits 1 when an upstream fails its probe or the latest reload was refused, so a script can tell a running tailgate from a working one. The socket answers whether or not the admin page is configured.

## Startup Failures

Nothing serves until every startup step succeeds, so a failure is downtime, never an unauthenticated window.

| Symptom | Cause | Fix |
| --- | --- | --- |
| Exits after 90 seconds | no auth key and no saved state | set `TS_AUTHKEY`, or run once with `--open-login` on a machine with a browser (waits five minutes) |
| Refuses to serve after joining | the joined name doesn't match `node.tailnet`, usually because the control server suffixed a taken hostname | delete the stale node in the admin console and [rejoin](#node-key-rotation) |
| Favicon error | the optional `favicon` path can't be read or is empty | fix the path or file |
| Config refused for an unknown key | an `oidc` section from a release that used tsidp | delete it (`tailgate grant` and the tsidp client and ACL grant it wrote are no longer used) |
| Mode or owner error | config or `state_dir` readable beyond its owner or owned by another user, or the config's directory writable by others | see [Running as a Service](#running-as-a-service) |

`favicon` is served at `/favicon.ico` under a root page that links it. Without one, icon crawlers give a client like claude.ai Tailscale's logo for a `*.ts.net` node.

## Connecting Clients

There is no registration or client secret: a client identifies itself with a [Client ID Metadata Document](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/), as claude.ai and FastMCP do.

1. Give the client the upstream's URL, `https://<node>.<tailnet>.ts.net/mcp/<name>`. It discovers the authorization server from the `401`. If it asks for an authorization server URL, give tailgate's origin.
2. Open the authorization link on a device on the tailnet. Consent identifies you by the connection, so a browser on the public internet is told to move.
3. Check the client, the host publishing its metadata document, where approving returns to, and the upstream. The page warns when that is not the client's own host, and shows the rest under Request details.
4. Approve with a passkey. The token covers that one upstream, and the client refreshes it on its own while you [stay on the tailnet](security.md#tailnet-membership) and the client never goes [`consent.grant_idle_lifetime`](#configuration) without refreshing, thirty days by default. Under `passkey`, you approve again every thirty days by default.

<p align="center">
  <img src="images/not-on-tailnet.png" width="380" align="top" alt="The page a browser on the public internet gets at /authorize, telling the person to open the same URL from a device on the tailnet.">
  <img src="images/consent-redirect-warning.png" width="380" align="top" alt="The consent page for a client whose redirect goes to localhost, warning that the code goes to a program on the computer and that tailgate cannot tell which one.">
</p>

### Passkeys

Approving needs JavaScript and a passkey (iCloud Keychain, a password manager, or a security key) for tailgate's hostname. Denying needs none. With `state_dir` set, enroll one with a link from the running tailgate, on its host as its user:

```sh
tailgate enroll --config tailgate.hujson you@example.com
```

Open the link within fifteen minutes from a tailnet device signed in as that login. It works once. Approvals from any device the passkey syncs to then use it. Run it again for a second passkey, such as a security key, or pass `--replace` to drop the person's existing passkeys for a lost device. Grants stay as they are.

Without `state_dir`, the first approval creates the passkey instead, and a restart forgets it.

Under the [`passkey` profile](#public-consent), the link enrolls whichever browser opens it first, for the person it names. Send it only to them.

### Existing Tokens

If you already hold tokens from the same client for the same upstream, the page lists them and asks whether to replace one or keep all. A hosted client like claude.ai uses one client ID for every account, so tailgate can't tell a reconnect from a second account. Name each connection when you approve it, such as Work or Personal, and the page lists it by that name. An unnamed one is listed by when it was approved and last refreshed.

- Replace revokes the chosen token once the client redeems its new code. The new token keeps the replaced one's name unless you give it another.
- Keep all connects a second account without disconnecting the first.
- `/grants` lists the tokens issued in your name, names or renames one, and revokes one you no longer use. Each shows the [device that approved it](security.md#approval-origin), or the browser's IP address under the `passkey` profile, so you can revoke one you don't recognize.

A name is a label for you. Policy never reads it, and renaming a token leaves the upstreams it works for unchanged.

<p align="center">
  <img src="images/consent-replace.png" width="380" align="top" alt="The consent page when the client already holds two tokens for the upstream, named Work and Personal. It offers to replace either or keep them all.">
  <img src="images/grants.png" width="380" align="top" alt="The grants page, listing each connected client by its name, or by its host when it has none, with a Revoke button.">
</p>

### Policy

Policy is allow-only: an upstream with no rule is reachable by nobody, and consent tells a person no rule allows instead of offering a token. Every allow condition names a person by `sub` or `email`, and a `claim` beside it narrows when that person is allowed.

| Match | Value |
| --- | --- |
| `sub` | your bare decimal Tailscale user ID |
| `email` | your tailnet login name |
| `claim.name` | your Tailscale display name, which you can edit, so it identifies nobody |
| `claim.client_id` | the client ID |
| `claim.aud` | the upstream's canonical URI |

A condition with neither `sub` nor `email` refuses the config, since its claims alone would fit every tailnet member. So does any other claim, or an empty value. Nothing allows everyone on the tailnet at once: list each person.

## Getting a Token

```mermaid
sequenceDiagram
  autonumber
  participant C as MCP client
  participant T as tailgate
  participant P as person's browser
  participant U as upstream

  C->>T: POST /mcp/rex, no token
  T-->>C: 401, WWW-Authenticate names the metadata
  C->>T: GET /.well-known/oauth-protected-resource/mcp/rex
  T-->>C: authorization server is tailgate's origin
  C->>T: GET /.well-known/oauth-authorization-server
  T-->>C: authorization server metadata
  Note over P,T: the browser must be on the tailnet
  P->>T: GET /authorize with client_id=https://... and resource=.../mcp/rex
  T->>T: identify the peer, then fetch the client's metadata document
  T-->>P: consent page
  P->>T: POST /authorize, approve, signed with the person's passkey
  T-->>P: 303 to the client's redirect URI with a code
  C->>T: POST /token with the code and PKCE verifier
  T-->>C: access and refresh tokens, aud = .../mcp/rex
  C->>T: POST /mcp/rex with Bearer token
  T->>T: lookup, audience, and policy checks
  T->>U: forward, token stripped
  U-->>T: response, JSON or SSE
  T-->>C: response, JSON or SSE
```

A client that skips discovery joins at step 5, probing `/.well-known/oauth-authorization-server` at the MCP origin.

## Node Key Rotation

Rotation is a rejoin, in this order:

1. Delete the node in the tailnet admin console.
2. Delete `state_dir`. This also deletes `tokens.json`, so every client goes back through consent.
3. Start tailgate with a fresh `TS_AUTHKEY`, or once with `--open-login`.

Deleting the node first frees the hostname. A held name comes back suffixed, such as `tailgate-1`, which moves every audience away from the URL clients were given. With `node.tailnet` set, tailgate refuses to serve in that case. It can't name the stale node, so check the admin console.

## Limits

| Limit | Value | Configurable |
| --- | --- | --- |
| Request body | 1 MiB | no |
| Session binding lifetime | 1 hour | no |
| `max_children` (stdio) | 4 | per upstream |
| `max_total_children` (stdio) | 64 | per upstream |
| `idle_timeout` (stdio) | `5m` | per upstream |

`max_children` bounds one caller's busy sessions on an upstream. At the cap, a new session evicts that caller's least recently used idle one.

`max_total_children` bounds an upstream's live children across every caller, and must be at least `max_children`. At this cap a caller can still replace an idle child of its own, but never takes another caller's: it gets `429` until a child exits or `idle_timeout` reaps one. Enough callers holding children can therefore keep a late one out, so size it to the host and shorten `idle_timeout` if that happens.

## Operating Notes

The Funnel listener also accepts tailnet peers on the same port, which is how consent knows who is approving. An MCP request needs a bearer token either way.

### Logging

The optional top-level `log_level` sets the least severe record written. A reload applies it, so a running tailgate can be inspected without a restart.

| Level | Per-request record |
| --- | --- |
| `error`, `warn`, `info` (default) | none |
| `debug` | method, host, path, and header names |
| `trace` | the same, with header values |

At `trace`, `Authorization`, `Proxy-Authorization`, and `Cookie` show only a scheme or cookie name and a short SHA-256 fingerprint. Other headers are logged as sent, so lower the level afterwards. No level logs the query string.

A non-empty `TAILGATE_TSNET_DEBUG` routes the embedded node's logs to `slog`, where Funnel ingress problems show up.

[architecture.md](architecture.md) maps the internals. [security.md](security.md) covers trust boundaries and known limitations.
