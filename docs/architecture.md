# Architecture

Every request arrives at `internal/router` from the embedded tsnet node's Funnel listener and leaves through a `proxy.Transport`. This document maps what calls what. Each package's doc comment states its own contract, and [security.md](security.md) covers the defenses this code enforces.

<p align="center">
  <img src="images/topology.svg" width="800" alt="An MCP client on the public internet reaches the tailgate node through the Tailscale Funnel edge. The node is on the tailnet and runs on a host machine. A person's browser on the same tailnet reaches the node directly to approve the client. tailgate fetches the client's metadata document from the client's origin, forwards authorized calls to HTTP, Unix-socket, and stdio MCP servers on the host, and persists token digests and passkeys to tokens.json.">
</p>

## Endpoints

The router dispatches in this order, after the origin check:

| Path | Handler |
|---|---|
| `/.well-known/oauth-protected-resource[/mcp/<name>]` | RFC 9728 protected-resource metadata (`internal/resource`) |
| `/.well-known/oauth-authorization-server[/mcp/<name>]`, `/authorize`, `/authorize/passkey-failure`, `/token`, `/grants`, `/enroll`, `/signin` | Authorization server (`internal/authserver`) |
| `/`, `/favicon.ico` | Root page and icon (`internal/site`) |
| `/mcp/<name>` | The named upstream's transport, behind the request pipeline |
| anything else | `404`, logged but not audited, since no authorization decision was made |

`/mcp/<name>` matches by [exact-segment membership](security.md#exact-segment-routing) in the configured upstream set. The metadata handler applies the same rule, so no name can route without addressable metadata.

## Request Pipeline

<p align="center">
  <img src="images/request.svg" width="800" alt="The checks a request to /mcp/name passes in order: origin, authenticate, authorize, session, body, protocol, then dispatch to the upstream with the client's token stripped. Each check shows the status it refuses with.">
</p>

The upstream steps are an ordered slice in `internal/router`, each returning nothing or a refusal that ends the request. `newPipeline` is the order and `TestPipelineOrder` pins it. The origin check has the same shape but runs ahead of routing, since it guards every path tailgate serves. It audits the upstream name only when the path resolved to a configured one.

| Step | Checks | Refuses with |
|---|---|---|
| origin (before routing) | A present `Origin` normalizes to the canonical Funnel origin | `403` |
| authenticate | Bearer token verifies against the upstream's canonical resource URI | `401` with `WWW-Authenticate`, or `503` when verification cannot run |
| authorize | Policy: the upstream's rules in configured order, first matching `allow` wins, conditions within an entry conjunctive. Audited on every allow and deny | `403` |
| session | A repeated `Mcp-Session-Id`; otherwise a single one against the binding table, when the transport does not manage its own sessions | `400` for a repeat, `404` for an unbound or foreign session |
| body | Buffers the body rather than wrapping it, so an overflow answers before streaming starts | `413` |
| protocol | `MCP-Protocol-Version`, and for the header-mirroring era the mirrored headers against the body | `400` |

`TestAuthenticationPrecedesEveryOtherCheck` holds authentication ahead of body limiting and protocol validation; [Request-Path Defenses](security.md#request-path-defenses) gives the reasons. Protocol validation follows body limiting because it reads the buffered body.

A refusal is one value: status, body, and the authorization decision to record, if any. `Router.answer` is the only place one is written, so no decision is dropped. A `400` always has a JSON-RPC error body ([JSON-RPC Refusals](security.md#json-rpc-refusals)). `TestRefusals` covers every refusal.

Dispatch clones the request with the identity in its context, strips credentials, and resets `URL.Path` to `/`, so the upstream never sees the `/mcp/<name>` prefix.

## Tokens

`auth.Tokens` holds every token tailgate has issued, keyed by the token's HMAC-SHA256 digest. `Verify` is a lookup that rejects anything outside the [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750) token grammar, an unknown or expired token, and a token whose audience is not the requested upstream's canonical URI. The router calls `Hold`, which verifies the same way and registers the request under its grant: revoking the grant cancels the context of every request it has in flight, and each request's context also ends at its own token's expiry.

| Table | Entries live | Cap | When full |
|---|---|---|---|
| Access tokens | 1 hour | 16,384 | Evicts the least recently used |
| Refresh tokens | 30 days or `grant_idle_lifetime`, renewed on each rotation while the person is [on the tailnet](security.md#tailnet-membership), or up to `consent.grant_lifetime` under the `passkey` profile | 16,384 | Evicts the least recently used |
| Rotated refresh tokens | Until each would have expired | 65,536, and 1,024 per grant | Refuses new entries |
| Revoked grants | Until their last token could have been issued | 4,096 | Refuses new entries |

### Persistence

Without `state_dir`, the tables live in memory and a restart sends every client back through consent. With it:

- The tables, with each token as its HMAC digest, and the enrolled passkeys' public records are written to `state_dir/tokens.json` after every issue and revocation, and read at startup.
- A redemption is written with the pair its refresh issues, so a crash cannot record a client's only refresh token as spent.
- A failed write advances the item's generation past the file it leaves, or removes the file when the item cannot be updated, so the file is current, older than the item, or absent. An unreadable file is renamed to `tokens.json.unreadable` and the tables start empty.
- A keychain item (service `dev.bendrucker.tailgate`, account the absolute `state_dir`) holds 32 random bytes, from which the digest and MAC keys derive, and an 8-byte generation. A systemd unit passes the key as the `tailgate-token-key` credential instead, with the generation in `state_dir/tokens.generation`. When neither can be opened, the tables live in memory.
- Each write stores the next generation in the file, renames it into place, then advances the item. At startup the file must verify and carry the item's generation, or the next one after a crash between rename and update. A verified file of an older generation gives up its passkeys and no tokens. Anything else is renamed aside.

## Authorization Server

`internal/authserver` issues the tokens tailgate's resources accept, at tailgate's own origin, where both spec-following clients and those assuming same-origin OAuth (claude.ai among them) look.

<p align="center">
  <img src="images/authorization.svg" width="800" alt="Sequence of a first connection. The client's request without a token gets a 401 naming tailgate's metadata. The client sends the person's browser to /authorize. tailgate identifies the person from the tailnet connection, fetches the client's metadata document, and shows the consent page. The person approves with a passkey, the client redeems the code at /token, and its next request carries the bearer token.">
</p>

[Getting a Token](deploying.md#getting-a-token) has every request in the exchange.

| Endpoint | Does |
|---|---|
| `GET /.well-known/oauth-authorization-server` | [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414) metadata: `code` response type, authorization-code and refresh-token grants, no client authentication, S256 PKCE, resource indicators, CIMD support, `iss` in authorization responses. No OpenID discovery, since tailgate issues no ID tokens. |
| `GET /authorize` | Identifies the person before fetching the client's document, by a tailnet peer with `WhoIs` or, under the `passkey` profile, by a session, rendering a sign-in page when there is none. Then checks the request and policy, and renders the consent page with a passkey ceremony |
| `POST /authorize` | Identifies the peer again, asks policy again, verifies the passkey response, and mints a code |
| `POST /authorize/passkey-failure` | Logs a passkey ceremony the consent page saw fail in the browser, for the person the page was shown to |
| `POST /token` | Redeems a code against its PKCE verifier, or rotates a refresh token |
| `GET /grants`, `POST /grants` | Lists the asking person's live grants with where each was approved from, and renames or revokes one of them |
| `POST /signin` | Under the `passkey` profile, verifies a discoverable passkey assertion and sets the session cookie consent and `/grants` identify the person by |
| `GET /enroll`, `POST /enroll` | Renders the enrollment page for a tailnet peer, starts a passkey registration ceremony for the code's login, and adds the verified passkey |

`/register` is absent: CIMD is the registration mechanism. `internal/cimd` fetches a client's document through an egress-guarded client and caches it for the lifetime its origin asks for, clamped between a minute and a day. A failed fetch is never cached.

These tables live in memory, are capped, and are forgotten on restart, which costs a person mid-consent one retry:

| Table | Lifetime | Cap |
|---|---|---|
| Pending consent | 10 minutes | 1,024 |
| Authorization codes | 5 minutes | 4,096 |
| Redeemed codes, holding what each was bound to and its grant, never its tokens | 1 hour | 4,096 |

A consent profile, chosen once when the server is built, identifies the person for every endpoint above: `tailnetProfile` by the peer's `WhoIs`, `passkeyProfile` by a sign-in session for one of `consent.people`. Every passkey prompt, whether approval, first-use enrollment, sign-in, or enrollment with a code, starts and finishes in `ceremony.go`, which generates the challenge, builds the options, verifies the answer, and records the passkey it used or created.

Passkey verification in `passkey.go` is ES256 only, on the standard library and the CBOR decoder `tsnet` brings in. `passkey_oracle_test.go` holds it to [go-webauthn](https://github.com/go-webauthn/webauthn), a test-only dependency, on fixed cases and fuzzing. The one intended difference is the attestation statement, which only go-webauthn checks.

## `proxy.Transport`

`proxy.Transport` is `http.Handler` plus `Shutdown` and `Close`: HTTP itself is the contract. A transport receives only authorized, rewritten requests and owns its own timeout policy, since only it knows whether a response is a bounded JSON object or a stream.

`internal/proxy` holds what both transports share:

- `StatusOf` maps the sentinel errors to statuses (table below).
- `Drain` is the shutdown sequence both transports embed: `Shutdown` stops accepting work and waits out in-flight requests, `Close` cancels whatever remains.
- `StripRequest` implements the [credential strip](security.md#credential-stripping).

| Error | Status |
|---|---|
| Unknown upstream, unknown session | `404`, the MCP signal to re-initialize |
| Caller at its child cap | `429` |
| Upstream unreachable | `502` |
| Upstream timed out | `504` |
| Transport draining | `503` |
| Anything unrecognized | `500` |

## HTTP Transport

`httptransport` wraps `httputil.ReverseProxy`.

- Construction never dials, so an unreachable upstream shows up per request as `502`.
- Compression is disabled and every write is flushed immediately, keeping SSE bytes intact and prompt.
- The outbound path is pinned to exactly the configured target path, since URL joining would turn `/mcp` into `/mcp/`.
- An upstream with a `socket` dials that Unix-domain socket whatever address the request names. See [Unix-Socket Upstreams](deploying.md#unix-socket-upstreams).
- Each exchange gets a one-minute timeout, canceled once the response's `Content-Type` is `text/event-stream`.

## stdio Transport

`stdiotransport` implements the server side of streamable HTTP over a child process. The caller's era decides the lifecycle:

| Revision | Child | Created by |
|---|---|---|
| Through 2025-11-25 | One per session | `initialize` |
| 2026-07-28 | One per identity, shared across its concurrent requests | First request |

A caller's JSON-RPC ID never reaches the child. The transport substitutes a random ID on the way in and restores the caller's on the way out, since independent POSTs and retries can reuse an ID the child is still working on. The minted ID is unguessable, so no caller can name another's request.

A notification is the one caller message that carries no ID to substitute. It is still re-encoded, so it reaches the child's line-framed input escaped as a request is. `notifications/cancelled` is translated to the minted ID of the caller's own in-flight request and dropped when it names none. A request whose caller hangs up or whose exchange times out is cancelled at the child the same way. tailgate drops a child's server-initiated requests, so a POSTed response answers nothing and is never forwarded. It gets `202` in the stateful era and `400` in the stateless one.

### Stateful Sessions

`initialize` reserves a cap slot, mints a cryptographically random session ID, spawns the child, and runs the handshake. The session ID is bound to both the child and the identity that created it. `DELETE` terminates the session.

### Stateless Children

The first request starts the child and every concurrent arrival waits on the same ready signal. The start runs on no request's context, so a caller that hangs up during it fails only itself. A `server/discover` probe settles the child's era:

| Probe result | Meaning |
|---|---|
| An answer | The child speaks the revision |
| Error in `-32020` to `-32099` | It speaks the revision and declined, so the child fails as unavailable |
| Any other error | A legacy child: tailgate runs the `initialize` handshake itself |

`subscriptions/listen` is the one response held open and exempt from the exchange timeout:

- The listener registers before the request is sent, so no notification is lost.
- Notifications flow as SSE frames, with a comment keep-alive every thirty seconds.
- The child's response to the listen request ends the stream.
- A listener that falls behind is closed rather than block the child's single reader. It keeps its stream slot until its handler returns.
- Each event has the exchange timeout to reach the client, and a stream whose client stops reading ends there.

### Concurrency and Reaping

- The cap is per identity per upstream, defaults to 4, and counts live processes: a slot releases only when the child has exited.
- A second cap bounds the upstream's children across all identities and defaults to 64. A child's slot counts against both.
- A reaper terminates sessions idle past the configured timeout, five minutes by default.
- At the cap, a new session evicts the caller's least recently used idle session. The evicted client gets `404` and re-initializes.
- A session with a request in flight or an open subscription stream is never evicted. The cap answers `429`, with a JSON-RPC error body, only when every one of the caller's sessions is busy, or when the upstream is full and the caller has no idle session of its own to give up. Another identity's child is never evicted.

### Child Processes

- Children inherit tailgate's environment minus every `TS_` and `TAILGATE_` variable, plus whatever the upstream's config adds and, when the upstream opts in, [who the caller is](deploying.md#per-user-data). A child with a `uid` inherits only `PATH`, `LANG`, `LC_*`, `TZ`, and `TMPDIR`.
- Termination closes stdin, waits two seconds, then kills the whole process group, so wrappers like `npx` and `uv` do not orphan the real server. A child that exits sooner has its group killed before it is reaped, so nothing it started outlives it by detaching from the pipes.
- A child whose stdout framing breaks, or that stops reading stdin, is torn down immediately.

## Session Binding

HTTP upstreams mint their own session IDs, so the router binds each one to the identity that created it.

- A binding is recorded only when the upstream answers with a 2xx, and released when a `DELETE` succeeds or the upstream answers `404`.
- The table holds 4,096 entries with a one-hour TTL refreshed on use.
- Eviction takes from the subject holding the most bindings first, and a binding in use by a request or stream never expires mid-response.

## Protocol Revisions

tailgate speaks every MCP revision from [2024-11-05](https://modelcontextprotocol.io/specification/2024-11-05) through [2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28) and resolves the revision per request, because it controls neither the clients it serves nor the servers it fronts. `internal/protocol` is the single place that knows which revision has what.

- `Parse` resolves `MCP-Protocol-Version`. An absent header means 2025-03-26, and an unrecognized value is refused with the supported list attached. The router refuses a duplicated header before parsing.
- `ValidateMirrored` requires `Mcp-Method` to equal the body's method, the header and `_meta` protocol versions to agree, and `Mcp-Name` (decoded through the `=?base64?…?=` sentinel) to equal the named tool, prompt, or resource. Disagreement is a `400` with JSON-RPC code `-32020`, naming the offending header but not the caller's value.
- `ReadEnvelope` is the one reading of a message that `ValidateMirrored` and the stdio transport share. It refuses a repeated or case-variant member name and an ill-formed compared string in the message, `params`, and `params._meta`, so the bytes forwarded read the way they were checked.
- `DroppedByConnection` names a validated header a request's `Connection` header lists, which the router refuses with a `400`, since a proxy deletes what that header lists.
- `Mcp-Param-*` headers are forwarded unchecked, and a notification that carries no mirrored headers is left alone.

## Startup

`main` loads the config and builds the ingress `ingress.mode` names: a tailnet node under `funnel`, or an `internal/tlsingress` server under `tls`. It wraps that in the mode's adapter from `ingress.go`, `funnel` or `tlsIngress`, which returns the public origin, adds the mode's own checks to the handler, and gives the admin page its tailnet node. Under `funnel`, `serve` also gets the `Identify` function the authorization server resolves people with. Neither role names a Tailscale type, so the sequence runs without a control server in tests. `serve` runs in a forced order, and nothing serves until every step succeeds:

1. Bring the ingress up. A tailnet node joins, bounded so an unauthenticated node fails instead of waiting forever (see [Startup Failures](deploying.md#startup-failures)). A TLS ingress loads its certificate or sets up ACME.
2. Seed resource URLs from the public host: `ingress.public_url`, or the joined FQDN.
3. Build the token store and the authorization server, over the node's `Identify` under the tailnet profile, or over `consent.people` under the passkey profile.
4. Assemble the router.
5. With `state_dir` set, bind `admin.sock` there for `tailgate enroll`, `tailgate reload`, and `tailgate status`.
6. With `admin` set, serve the admin page (`internal/adminui`) on its tailnet-only listener.
7. Serve on the ingress listener. With `tls`, the adapter wraps the router in the `Host` check, and a connection from a listed relay is read for its PROXY protocol header before TLS.

## Reload

The router is the one piece a configuration change rebuilds. On `SIGHUP` or `tailgate reload`:

1. Load the file again, refusing a changed `node`, `ingress`, `consent`, or `admin` section.
2. Run the same router assembly startup did.
3. Swap the new router in atomically behind the listener.
4. Drain and close the previous router in the background under the shutdown deadline.

The token store, authorization server, and client metadata cache sit outside the router and reach the current one through the reloader. A reload never invalidates a token, and a new resource is authorizable once the swap lands. A failed reload is logged and leaves the previous router serving. See [Reloading](deploying.md#reloading).

## Shutdown

1. Stop accepting connections.
2. Drain transports for up to 30 seconds, so in-flight requests and open streams finish.
3. Give remaining HTTP connections 10 more seconds, then hard-close what is left.
4. Leave the tailnet.

The stdio transport's `Close` kills children first, since a request blocked on a child is released by that child's death. It then expires the write deadline of every response still in flight, so a client that has stopped reading holds neither `Close` nor a reload.
