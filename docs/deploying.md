# Deploying tailgate

## Installing

Each `v*` tag publishes `tailgate-darwin-arm64` and a `.sha256` to its GitHub release. The binary is built with cgo, signed as `dev.bendrucker.tailgate` under the hardened runtime, and carries GitHub build provenance. mise installs it as `tailgate`:

```toml
[tools."github:bendrucker/tailgate"]
version = "latest"
asset_pattern = "tailgate-darwin-arm64"
```

mise verifies the artifact attestation by default (`github.github_attestations`), which proves the repository but not the workflow. To require the release workflow:

```sh
gh attestation verify "$(mise which tailgate)" \
  --repo bendrucker/tailgate \
  --signer-workflow bendrucker/tailgate/.github/workflows/release.yml
```

Releases are signed with a Developer ID Application certificate. The designated requirement, which keychain ACLs and socket servers check, names the team rather than the certificate, so every release passes, across certificate renewals too:

```sh
codesign -d -r - "$(mise which tailgate)"
# anchor apple generic and identifier "dev.bendrucker.tailgate" and certificate leaf[subject.OU] = <TEAM_ID>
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

### Gatekeeper

The release binary is not notarized. Installed by mise it runs as is, since Gatekeeper assesses only binaries marked `com.apple.quarantine` and mise doesn't set it. A browser download is quarantined and refused. Verify the attestation, then clear the attribute:

```sh
xattr -d com.apple.quarantine tailgate-darwin-arm64
```

### Release Signing Setup

The signing key lives only in the `release` environment's secrets. Setup is one-time and attended.

1. Create the environment and restrict it to `v*` tags, so only a release run can read its secrets:

   ```sh
   gh api -X PUT repos/bendrucker/tailgate/environments/release \
     -F 'deployment_branch_policy[protected_branches]=false' \
     -F 'deployment_branch_policy[custom_branch_policies]=true'
   gh api -X POST repos/bendrucker/tailgate/environments/release/deployment-branch-policies \
     -f name='v*' -f type=tag
   ```

2. Create a Developer ID Application certificate in the Apple Developer account, from Xcode or the Certificates page, and export it from Keychain Access with its private key as a `.p12` protected by a generated password. Upload it without printing any secret:

   ```sh
   umask 077
   p12=~/Downloads/developer-id.p12
   password=~/Downloads/developer-id.password
   base64 -i "$p12" | gh secret set SIGNING_P12_BASE64 --env release --repo bendrucker/tailgate
   gh secret set SIGNING_P12_PASSWORD --env release --repo bendrucker/tailgate < "$password"
   security find-certificate -c "Developer ID Application" -Z \
     | awk '/SHA-1/ { print tolower($3) }' \
     | gh variable set SIGNING_CERT_SHA1 --env release --repo bendrucker/tailgate
   gh variable set SIGNING_TEAM_ID --env release --repo bendrucker/tailgate --body <TEAM_ID>
   rm -f "$p12" "$password"
   ```

3. Run the release workflow on a tag. It refuses a p12 that doesn't hold the public `SIGNING_CERT_SHA1`, then checks that the signed binary's designated requirement and `TeamIdentifier` name `SIGNING_TEAM_ID`.

Renewing the certificate under the same team leaves the requirement and the partition unchanged. A keychain item created by a build from another team, or with none, stays unreadable to releases: delete it, after which every client consents again.

## Unix-Socket Upstreams

An HTTP upstream with `socket` set is dialed over that Unix-domain socket instead of TCP:

- The path must be absolute and at most 103 bytes, the limit of macOS's `sun_path`.
- The `url` must be `http`. Its host is sent only as the `Host` header.

tailgate does not authenticate the listener. Put the socket in a `0700` directory owned by the server's user, and run tailgate as that user, so no other user can stand in for the server.

The server can authenticate tailgate: on macOS, `getsockopt` with `LOCAL_PEERTOKEN` returns the connecting process's audit token, and `SecCodeCreateWithAuditToken` with `SecCodeCheckValidity` checks it against tailgate's designated requirement:

```text
anchor apple generic and identifier "dev.bendrucker.tailgate" and certificate leaf[subject.OU] = <TEAM_ID>
```

Get the filled-in requirement from [`codesign -d -r -`](#installing). Any release passes wherever it is installed, and a `go install` build fails. Record the requirement in a comment beside the upstream in the config.

## Tailnet Prerequisites

Grant the `funnel` node attribute to tailgate's node in the tailnet policy. Without it, Funnel fails at the public edge.

The node key, in `state_dir`, is the longest-lived credential: after the first join it replaces the auth key, and whoever reads it is tailgate on your tailnet. `node.tags` sets its lifetime and states the node's identity in the config instead of leaving it to the auth key.

| Node | Key lifetime | Identity in config |
| --- | --- | --- |
| Untagged | the tailnet's [key expiry](https://tailscale.com/kb/1028/key-expiry), six months by default, then offline until reauthenticated | no |
| Tagged | [no expiry by default](https://tailscale.com/docs/features/access-control/key-expiry): stays up, credential unbounded | yes |
| Untagged, expiry disabled by hand | unbounded | no (avoid) |

Prefer untagged with a scheduled [rejoin](#node-key-rotation). Tag when a rejoin is impractical, or a shared tailnet needs the identity more than the bound, and grant the tag in your tailnet policy so the control server lets the node adopt it.

## Running as a Service

tailgate refuses to start if the config file or `state_dir` is readable by anyone but its owner.

| Path | Mode | Holds |
| --- | --- | --- |
| config file | `600` | every stdio upstream's credentials in `env` |
| `state_dir` | `700` | the node key, the TLS private key, and `tokens.json` |

`tsnet` creates a missing `state_dir` at `0700` but leaves an existing one as it is. Set `TS_AUTHKEY` for the first start so the node joins unattended; later starts reuse the node key. launchd sketch:

```xml
<dict>
  <key>Label</key><string>com.bendrucker.tailgate</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/tailgate</string>
    <string>-config</string>
    <string>/etc/tailgate.hujson</string>
  </array>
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
ExecStart=/usr/local/bin/tailgate -config /etc/tailgate.hujson
ExecReload=/bin/kill -HUP $MAINPID
Environment=TS_AUTHKEY=tskey-auth-...
Restart=always
TimeoutStopSec=60
```

On `SIGINT` or `SIGTERM`, tailgate drains in-flight requests and SSE streams for up to 30 seconds, then waits up to 10 more for connections that never reached a transport. Keep the supervisor's kill timeout above 40 seconds.

## Reloading

`SIGHUP` reloads the config file without restarting the process:

```sh
launchctl kill SIGHUP system/com.bendrucker.tailgate
```

| What | On reload |
| --- | --- |
| Upstreams | rebuilt: added ones appear, removed ones answer `404` |
| Transports | replaced; old ones drain in the background for up to 30 seconds |
| `policy`, `favicon`, `log_level` | take effect on the next request |
| `node` | fixed for the life of the process; a changed section refuses the reload |
| Tokens | survive |
| Sessions | end: a stateful client's next request answers `404`, the MCP signal to re-initialize |
| stdio children | of the previous configuration, terminated once their in-flight requests finish |

A file that fails to load or routes that fail to build also refuse the reload. Every refusal is logged with its reason, and the running configuration keeps serving.

## Startup Failures

Nothing serves until every startup step succeeds, so a failure is downtime, never an unauthenticated window.

| Symptom | Cause | Fix |
| --- | --- | --- |
| Exits after 90 seconds | no auth key and no saved state | set `TS_AUTHKEY`, or run once with `-open-login` on a machine with a browser (waits five minutes) |
| Refuses to serve after joining | the joined name doesn't match `node.tailnet`, usually because the control server suffixed a taken hostname | delete the stale node in the admin console and [rejoin](#node-key-rotation) |
| Favicon error | the optional `favicon` path can't be read or is empty | fix the path or file |
| Config refused for an unknown key | an `oidc` section from a release that used tsidp | delete it (`tailgate grant` and the tsidp client and ACL grant it wrote are no longer used) |
| Mode error | config or `state_dir` readable beyond its owner | see [Running as a Service](#running-as-a-service) |

`favicon` is served at `/favicon.ico` under a root page that links it. Without one, icon crawlers give a client like claude.ai Tailscale's logo for a `*.ts.net` node.

## Connecting Clients

There is no registration or client secret: a client identifies itself with a [Client ID Metadata Document](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/), as claude.ai and FastMCP do.

1. Give the client the upstream's URL, `https://<node>.<tailnet>.ts.net/mcp/<name>`. It discovers the authorization server from the `401`. If it asks for an authorization server URL, give tailgate's origin.
2. Open the authorization link on a device on the tailnet. Consent identifies you by the connection, so a browser on the public internet is told to move.
3. Check the client, the host publishing its metadata document, and the upstream. The page warns when the code will go to a different host, and shows the rest under Request details.
4. Approve with a passkey. The token covers that one upstream, and the client refreshes it on its own for thirty days.

<p align="center">
  <img src="images/not-on-tailnet.png" width="380" align="top" alt="The page a browser on the public internet gets at /authorize, telling the person to open the same URL from a device on the tailnet.">
  <img src="images/consent-redirect-warning.png" width="380" align="top" alt="The consent page for a client whose redirect goes to localhost, warning that the code is sent to a different host than the one that published the client's metadata document.">
</p>

**Passkeys.** Approving needs JavaScript and a passkey (iCloud Keychain, a password manager, or a security key). The first approval creates one for tailgate's hostname, and later approvals, from any device it syncs to, use it. Denying needs none. To replace it, delete `tokens.json` or the [keychain item](#the-token-key), which ends every grant, and approve again.

**Existing tokens.** If you already hold tokens from the same client for the same upstream, the page lists them by approval and last refresh and asks whether to replace one or keep all. A hosted client like claude.ai uses one client ID for every account, so tailgate can't tell a reconnect from a second account.

- Replace revokes the chosen token once the client redeems its new code.
- Keep all connects a second account without disconnecting the first.
- `/grants` revokes a token you no longer use.

**Policy.** Policy is allow-only: an upstream with no rule is reachable by nobody, and consent tells a person no rule allows instead of offering a token.

| Match | Value |
| --- | --- |
| `sub` | your bare decimal Tailscale user ID |
| `email` | your tailnet login name |
| `claim.name` | your Tailscale display name |
| `claim.client_id` | the client ID |
| `claim.aud` | the upstream's canonical URI |

Any other claim, or an empty value, refuses the config.

## Getting a Token

```mermaid
sequenceDiagram
  autonumber
  participant C as MCP client
  participant T as tailgate
  participant P as person's browser
  participant U as upstream

  C->>T: POST /mcp/github, no token
  T-->>C: 401, WWW-Authenticate names the metadata
  C->>T: GET /.well-known/oauth-protected-resource/mcp/github
  T-->>C: authorization server is tailgate's origin
  C->>T: GET /.well-known/oauth-authorization-server
  T-->>C: authorization server metadata
  Note over P,T: the browser must be on the tailnet
  P->>T: GET /authorize with client_id=https://... and resource=.../mcp/github
  T->>T: identify the peer, then fetch the client's metadata document
  T-->>P: consent page
  P->>T: POST /authorize, approve, signed with the person's passkey
  T-->>P: 303 to the client's redirect URI with a code
  C->>T: POST /token with the code and PKCE verifier
  T-->>C: access and refresh tokens, aud = .../mcp/github
  C->>T: POST /mcp/github with Bearer token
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
3. Start tailgate with a fresh `TS_AUTHKEY`, or once with `-open-login`.

Deleting the node first frees the hostname. A held name comes back suffixed, such as `tailgate-1`, which moves every audience away from the URL clients were given. With `node.tailnet` set, tailgate refuses to serve in that case. It can't name the stale node, so check the admin console.

## Limits

| Limit | Value | Configurable |
| --- | --- | --- |
| Request body | 1 MiB | no |
| Session binding lifetime | 1 hour | no |
| `max_children` (stdio) | 4 | per upstream |
| `idle_timeout` (stdio) | `5m` | per upstream |

`max_children` bounds one caller's busy sessions on an upstream. At the cap, a new session evicts that caller's least recently used idle one.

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
