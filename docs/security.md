# Security Model

tailgate is an internet-facing authorization boundary: a validation gap in its request path exposes every MCP server behind it. [architecture.md](architecture.md) maps where each defense lives in the code.

## Trust Boundaries

| Party | Trusted with | Basis |
| --- | --- | --- |
| Internet caller | Nothing but its bearer token | TLS terminates inside tailgate, and a Funnel connection's remote address is the ingress relay, so it carries no tailnet identity. Under `tls` ingress no connection has a tailnet identity at all. |
| TCP relay under `tls` ingress | Moving encrypted bytes, and naming the client's address when listed | It never sees plaintext or a key. Only a relay listed in `ingress.proxy_protocol` can name the client, in a PROXY protocol v2 header; see [TLS Ingress](#tls-ingress). |
| Approving person | Authorizing a client | Under the default `tailnet+passkey` profile, `/authorize` answers only a tailnet peer, resolved to a user, and a public browser is told to use a tailnet device. Under the `passkey` profile, a passkey sign-in names one of the people the config lists. Either way the approval is signed with the person's passkey. |
| OAuth client | Codes sent to its own redirect URIs | Its `client_id` is an HTTPS URL serving a [Client ID Metadata Document](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/). Those redirect URIs and PKCE bind a code to it. |
| tailgate | Issuing and verifying every token | Tokens are opaque and verified by digest lookup, so nothing is signed. The one secret, the key protecting persisted grants, is in the macOS keychain or, on Linux, a systemd encrypted credential. |
| HTTP or stdio upstream | Request bodies, never credentials | Credentials are [stripped](#credential-stripping). stdio children are third-party code, running as tailgate's user unless given a `uid`, with every `TS_` and `TAILGATE_` variable scrubbed from their environment. |
| Admin page viewer | Reading status, revoking any user's grants, and registering a user's passkey, never configuration | A tailnet-only listener Funnel never routes, and a `WhoIs` login listed in `admin.people`. Registering a passkey also takes the admin's own passkey, signed at the page's origin. See [Admin Page](deploying.md#admin-page). |
| Unix-socket upstream | Whatever listens at the path | The socket's directory must admit only the server's user, and the server can check tailgate's code signature. See [Unix-Socket Upstreams](deploying.md#unix-socket-upstreams). |

The token endpoint and metadata are public, since a client's backend has no tailnet identity.

## Request-Path Defenses

Every check fails closed. On an MCP path:

| Defense | Refuses | Status |
| --- | --- | --- |
| [Fail Closed](#fail-closed) | A missing or invalid token; a policy denial; a panic | `401`, `403`, `500` |
| [Audience Binding](#audience-binding) | A token for another upstream, or expired | `401` |
| [Exact-Segment Routing](#exact-segment-routing) | An unconfigured name; a percent-encoded or non-clean path | `404` |
| [Origin Validation](#origin-validation) | A foreign or `null` browser `Origin` | `403` |
| [Session Binding](#session-binding) | Another identity's session | `404` |
| [Auth Before Spawn](#auth-before-spawn) | A caller at its child cap | `429` |
| [Resource Limits](#resource-limits) | A body over the size cap | `413` |
| [Header and Body Agreement](#header-and-body-agreement) | Disagreeing or repeated headers, or a body that reads two ways | `400` |

### Fail Closed

Any verification or authorization error denies the request.

- A policy condition that cannot be evaluated, such as an email match against a token without the claim, denies rather than being skipped.
- An allow condition that names no `sub` or `email` refuses the config at startup and at reload, since `claim.aud`, `claim.client_id`, and `claim.name` alone fit every tailnet member.
- An upstream with no allow rules denies everyone, and a rule with no conditions matches nobody.
- A panic in the request path becomes a `500` and never reaches an upstream.

### Credential Stripping

`proxy.StripRequest` removes the headers an upstream is known to take for a proxy's assertion about the caller. It runs in the router before dispatch and again in the HTTP transport on the way out, since `httputil.ReverseProxy` forwards inbound headers by default. Every name is compared case-insensitively and with `_` read as `-`. It removes:

- credentials: `Authorization`, `Proxy-Authorization`, `Cookie`
- forwarding and client address: `Forwarded`, `X-Forwarded`, any `X-Forwarded-` header, `X-Real-IP`, `X-Client-IP`, `X-Cluster-Client-IP`, `True-Client-IP`, `CF-Connecting-IP`
- request rewriting: `X-Original-URL`, `X-Rewrite-URL`
- tailgate's own identity headers: any `X-Tailgate-` header
- identity other authenticating proxies assert: `Remote-User`, `X-Remote-User`, `X-Remote-Email`, `X-Remote-Groups`, and any header starting `Tailscale-`, `X-Auth-Request-`, `X-Authenticated-`, `X-Webauth-`, `X-Goog-Authenticated-User-`, `X-Amzn-Oidc-`, or `X-Ms-Client-Principal`
- every trailer

This is a denylist. Any other header reaches the upstream as the caller sent it, so an upstream must not take identity, a client address, or authorization from a header outside the `X-Tailgate-` set below.

The caller's identity travels in the request context, which no caller can write. `forward_identity` sends it to an HTTP upstream as `X-Tailgate-Subject`, `X-Tailgate-Email`, and `X-Tailgate-Client-Id`, and `forward_user_id` sends a hashed ID as `X-Tailgate-User-Id`, all written after the strip. A stdio upstream gets [environment variables](deploying.md#per-user-data) instead, which its `env` can't override. Both are off by default so a third-party upstream does not learn every caller's tailnet login name. The hash is unkeyed: it withholds a `sub` but does not stop an upstream from confirming a guess.

### Audience Binding

Every token carries an [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) audience, compared byte for byte against the upstream's canonical URI. Neither side normalizes, so two spellings of one URI never pass different checks. Audience, expiry, and subject are checked on every request.

### Client Identification

A `client_id` must be an HTTPS URL with a path and no userinfo, fragment, or dot segments, whether or not they are percent-encoded. Its host must be in lower case and its port, if it names one, a plain port number, so one client has one spelling. The document there must repeat that exact URL, carry no secret, and allow the `none` auth method, even if the client prefers another. A token request carrying a secret is refused too.

Fetching a stranger's URL is an egress path, so it waits until tailgate has identified the tailnet peer and found no policy refusal for the upstream the request names. A request naming no configured upstream is refused only after the fetch, once there is a client to report it to. The fetch:

- dials only global unicast addresses after DNS resolution, never private, loopback, or tailnet ranges, an IPv6 range that embeds an IPv4 address (NAT64, 6to4, Teredo, IPv4-compatible, IPv4-translated), or a documentation, benchmarking, or reserved block
- follows no redirects
- caps the document at 16 KiB and the response headers at 32 KiB
- never caches a failure

The `redirect_uri` must exactly match the document, except the loopback port [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252#section-7.3) requires, and there the rest is compared as written with no userinfo on either side. The consent page shows the document's host beside the name the document claims, which is cut to 128 characters and stripped of control and bidirectional-override characters. It always names where the code goes, and warns when that is not the client's own host. A `localhost` redirect or an app's own scheme gets a stronger warning: any program can listen on the port or claim the scheme, so the document proves nothing about which one receives the code.

A document registering a redirect URI with a `javascript`, `data`, `vbscript`, `file`, `blob`, or `about` scheme is refused. A request that fails after its redirect URI validates and before a consent page is shown gets an error page with a link that carries the error to the client, never a redirect, so a request built to fail cannot send a tailnet visitor to a registered URI unasked ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700#section-4.11)). Once a person answers a consent page, errors redirect.

### Consent

`consent.identity` picks how the approver is identified. Under `tailnet+passkey`, the default, the approver is the user the tailnet puts behind the connection. Under `passkey`, it is the person whose passkey signed in, as [Public Consent](#public-consent) describes. Either way the approver is recorded when the page renders.

- The decision must come from that person within ten minutes, by the same means, and each pending entry answers once.
- The `Origin` check guards the form, and the pending handle is unguessable.
- The page renders only for a navigation. A `GET` whose `Sec-Fetch-Dest` or `Sec-Fetch-Mode` says otherwise, such as an image on another site, is refused before anything is identified or fetched. A request without those headers passes.
- A tagged node has no person behind it and is refused. So is a peer that is a Funnel ingress relay by its node or its capabilities, whatever the listener made of the connection.
- Policy is checked before the page offers a grant and again at the decision, so a person no rule allows gets nothing to approve.

The tailnet names the device, not who is at it, so any program there could post the form. Approving therefore requires the person's passkey; denying does not. The page carries a fresh 32-byte challenge and one script, allowed by digest in its content security policy, which also lets it post to its own origin and nowhere else. A ceremony the browser refuses never posts the form, so the script reports the error's name and message to `/authorize/passkey-failure`, which logs them for the person the page was shown to and changes nothing. tailgate checks:

- client data: a `webauthn.get` ceremony for this challenge, from tailgate's origin outside any frame
- authenticator data: signed for tailgate's host, user present and verified, nothing trailing
- the credential: one enrolled for this person, with the sync eligibility it had at enrollment
- the ES256 signature, and a rising counter on an authenticator that counts

Tests hold these checks to go-webauthn's, which tailgate does not ship.

### Public Consent

The `passkey` profile serves consent to any connection, Funnel included, so nothing about the network names the person. The config lists everyone who can sign in under `consent.people`, each with the `id` their tokens carry as `sub`, and the profile refuses to start without `state_dir`, since codes are its only way to enroll.

A request to `/authorize` or `/grants` with no session gets a sign-in page before tailgate identifies anyone or fetches anything. The sign-in is a WebAuthn assertion with an empty `allowCredentials`, so the page names nobody and offers any discoverable passkey for tailgate's origin:

- The challenge is 32 random bytes, single use, and valid for ten minutes.
- The posted assertion must come from tailgate's `Origin`. A sign-in from another site would otherwise sign the browser in with a passkey of that site's choosing.
- The user handle picks the configured person, and the assertion is verified against that person's passkeys alone, with the same checks as approval.
- Success sets `__Host-tailgate-session`: `Secure`, `HttpOnly`, `Path=/`, and `SameSite=Lax`, since a client sends the browser to `/authorize` with a cross-site navigation. The value is 32 random bytes, stored as its digest, valid for twelve hours. A person holds at most eight sessions, and the oldest gives way.

With a session, consent checks policy, fetches the client's document, and renders the page as under the tailnet profile. The approval is still signed with a passkey over the page's own challenge, so a stolen session cookie can't approve a client. Until the session expires, its holder can see consent pages and use `/grants`, which needs no passkey, to list, rename, and revoke that person's grants. The first approval in a session takes two passkey prompts, and later ones take one.

### Enrollment

With `state_dir` set, a passkey enrolls only through a code the operator issues. `tailgate enroll <login>` asks the running process over `state_dir/admin.sock`, a `0600` socket in the owner-only directory, so issuing one takes tailgate's user on the host. tailgate refuses to start, under either ingress, when `state_dir` already exists and is readable beyond its owner. The [admin page](deploying.md#admin-page) registers a passkey directly, with no code, for an admin in `admin.people` who signs with their own passkey at the page's origin first, since a tailnet login alone identifies a device rather than the person at it. The command prints `https://<origin>/enroll#<code>`:

- The code is 32 random bytes, stored as its digest, bound to one login, single use, and valid for fifteen minutes. At most 64 are outstanding.
- It is in the URL fragment, which browsers never send in a request, and the page posts it to `/enroll`.
- Under `tailnet+passkey`, `/enroll` requires a tailnet peer whom `WhoIs` names as the code's login, the same identification consent uses. Another person's code, an unknown one, or a spent one is refused before the browser creates anything. A bad link doesn't leave an orphan passkey on the device.
- Under `passkey`, the code alone names the person, so `tailgate enroll` refuses a login missing from `consent.people`, and whoever opens the link first enrolls. Hand the link over a channel only that person reads.
- The creation options require a discoverable credential with user verification, and exclude the person's existing passkeys. The same client-data and authenticator-data checks as approval apply. Attestation is not verified.
- Finishing spends the code whether or not the credential verifies. A code admits one attempt.
- The new passkey joins the person's others, up to 16. With `--replace`, it replaces them, for a lost device or a stale record. Existing grants stay either way, and `/grants` revokes them.

Each code issued and each passkey enrolled is logged at warn with the login.

Consent for a person with no passkey on record renders a refusal that gives the command, before policy or the client's document is consulted.

Without `state_dir` there is no socket, and a person's first approval enrolls their passkey, trusted on first use. A second enrollment that way is refused. A program that enrolls first holds the person's approvals until reset. tailgate cannot tell a first enrollment from one that follows a lost record, so the consent page warns that approving registers this device's passkey as theirs, and the enrollment is logged at warn with the person, the peer address, and the client.

### TLS Ingress

Under `tls` ingress tailgate terminates TLS on its own listener, so the boundary is the same as Funnel's: whatever sits in front relays TCP and holds nothing it could use.

- `ingress.public_url` is the only origin tailgate answers for. Every resource URL and audience comes from it, and a request whose `Host` names anything else gets `421 Misdirected Request` before routing. The check normalizes case, a trailing dot, and an explicit `:443`.
- A connection from an address in `ingress.proxy_protocol` must open with a PROXY protocol v2 header within five seconds, or it is closed. The header's source address is the client's for logs; a `LOCAL` header, as a relay's health check sends, keeps the socket's. Version 1 headers and payloads over 1 KiB are refused. A connection from any other address is never parsed for a header, so a client cannot claim an address.
- No HTTP header, `X-Forwarded-For` included, ever sets the client's address.
- With `cert_file` and `key_file`, the key must be readable only by its owner. tailgate rereads the pair when the certificate file changes, at most once a minute, and keeps the previous pair when the new one fails to load. Without them, tailgate obtains a certificate for the `public_url` host alone through ACME TLS-ALPN-01, caching it under `state_dir/acme`.

### Code and Token Handling

A code is bound to its client, redirect URI, PKCE challenge, resource, and identity. Only S256 is accepted.

Every authorization response, errors included, carries tailgate's issuer as `iss`, and the metadata says so ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)). A client that talks to several authorization servers checks it before redeeming, so a hostile one that sends the person to tailgate cannot collect tailgate's code.

| Event | Result |
| --- | --- |
| Code redeemed twice, the second time with its client and PKCE verifier | The tokens from the first redemption are revoked ([RFC 6749](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2)) |
| Redeemed code presented without them | Refused and logged. The tokens stay, so a code read from a browser's history cannot end a grant ([OAuth 2.1](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-13#section-7.5.3)) |
| Redemption refused for any reason | The code is consumed |
| Refresh token used | It rotates; the old one is remembered until it would have expired, up to 1,024 per grant |
| Rotated refresh token presented again, or by another client | Refused, and the whole grant lineage is revoked ([Security BCP](https://www.rfc-editor.org/rfc/rfc9700#section-4.14.2)) |
| Grant revoked, by any of the above or at `/grants` | Its tokens stop verifying, and every request and stream they have open ends |

The token endpoint refuses a request that repeats a parameter it reads, and reads one with no value as absent. `redirect_uri` is optional there, since an [OAuth 2.1](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-13#section-10.2) client no longer sends it and the PKCE verifier already ties the code to whoever started the flow. One that is sent must match.

An access token lasts one hour, and so does any request it opened: a stream still open at its token's expiry is closed, and the client refreshes and reopens it with nobody present. A stolen access token therefore holds a stream no longer than it verifies.

A refresh token lasts thirty days, or the `grant_idle_lifetime` of its upstream or of `consent`, and each rotation renews it. A client that stops refreshing for that long needs a new approval. What ends a grant that stays in use depends on the consent profile:

| Profile | The grant ends |
| --- | --- |
| `tailnet+passkey` | At the first refresh after the person's last device leaves the tailnet |
| `passkey` | Thirty days after approval, or `consent.grant_lifetime` |

### Tailnet Membership

Under `tailnet+passkey`, every refresh looks in the node's network map for an untagged device of the person who approved the grant. Without one, the grant is revoked with its tokens and open requests, and the client needs a new approval. An access token issued before the device left works until it expires, at most an hour. When the node has lost its network map, the refresh gets `503` and the grant stays.

| Device | Counts |
| --- | --- |
| Offline, or with an expired key | Yes, until it is removed from the tailnet |
| In another tailnet the node is shared with | Yes, since its owner can approve a client |
| Tagged | No |
| Hidden from tailgate's node by the tailnet policy | No |
| tailgate's own node | No |

The person is matched by tailnet user ID, which the MAC on [`tokens.json`](#grants-persist-beside-the-node-key) covers. Membership is the coordination server's word, received over the node's authenticated connection to it, and says nothing about who is using the account.

### Approval Origin

Under `tailnet+passkey`, a grant records the device its approval came from: its machine name at the time, its stable node ID, and when it joined the tailnet. `/grants` shows the name and date. The record is for the person to read, so policy and upstreams never see it, and removing that device ends the grant only when no other device [counts](#tailnet-membership).

A device reports the hostname its machine name comes from, so whoever runs it can pick a familiar one. Machine names are unique in a tailnet, so a copy of a name in use gets a suffix, as in `laptop-1`. The date comes from the coordination server. A device that joined shortly before an approval you don't remember is the one to look at.

Under `passkey`, no tailnet device is behind an approval, so the grant is marked passkey only and records the address the browser connected from. `/grants` shows both. The address never comes from an HTTP header:

| Ingress | Address |
| --- | --- |
| `funnel` | The client address Tailscale's relay reports to tailgate's node, or the tailnet address of a browser on the tailnet |
| `tls` | The connection's own address |
| `tls` behind a relay in `ingress.proxy_protocol` | The address in the relay's PROXY protocol v2 header |

tailgate can't tell a relay that `ingress.proxy_protocol` leaves out from a browser, so an approval through one records the relay's address. When the address can't be recovered, the grant has only the mark. An address is a hint, since a phone's changes often and a VPN hides it.

`/grants` says when a grant was approved before tailgate recorded its origin.

### Exact-Segment Routing

`/mcp/<name>` matches only by exact membership in the configured upstream set. Percent-encoded and non-clean paths are rejected, not normalized, so `/mcp//x`, `/mcp/x/../y`, and `%2e%2e` never alias a route. The well-known metadata subtree never routes to an upstream.

### Origin Validation

A browser `Origin` that does not normalize to one tailgate serves is refused, as is `null`: the DNS rebinding defense. A request without `Origin` is a non-browser client with no ambient credentials to rebind.

### Session Binding

A session binds to the identity that minted it. Anyone else gets the `404` an unknown session gets, so a probe confirms nothing. The check keys off the presented header, not the declared revision, so claiming a sessionless revision cannot shed it. Only a session the server minted, in a 2xx response, is recorded.

### Auth Before Spawn

Verification and policy gate session creation, so no stdio child spawns for an unauthorized caller. The child cap is per identity per upstream and counts live processes, so no caller can exceed it by churning sessions. A second cap bounds an upstream's children across all identities. It never evicts another identity's child, so many identities holding children can starve a late one until the idle reaper frees a slot.

A child at tailgate's uid can read the node key, every upstream's credentials, and a live bearer token from tailgate's process, whatever its environment. A stdio upstream can instead take a `uid` and `gid`, set together and applied before exec, and the child drops tailgate's supplementary groups. A tailgate that cannot change uid fails the spawn rather than run it uncontained. Such a child inherits only `PATH`, `LANG`, `LC_*`, `TZ`, and `TMPDIR` from tailgate's environment, so set `HOME` and anything else it needs in `env`, whose entries override inherited ones.

This is a uid boundary, not a sandbox. The child shares tailgate's network, filesystem, and process table, so it reaches the tailnet, reads anything world-readable, and sees other processes. Users of one upstream share that uid, so the [user ID](deploying.md#per-user-data) a child gets tells it whose data to use and does not keep it from another user's.

### Resource Limits

- `ReadHeaderTimeout` bounds the header phase against Slowloris.
- A request body has 30 seconds to arrive. The deadline ends with the body and never cuts a response stream.
- Bodies are buffered against a [size cap](deploying.md#limits).
- Per-exchange timeouts bound every response except contractually open-ended streams. A stdio response has the same timeout to reach its client, and an open-ended stream has it per event, so a caller that stops reading is cut off rather than left holding a handler, a stream slot, and its child.
- stdio children are capped per identity and in total per upstream. The total bounds the host's cost and not fairness: identities that fill it keep a late one out until a child exits or goes idle.
- Every in-memory table is capped. Token tables evict the least recently used entry, and a full pending-authorization table refuses new consent pages. One person holds at most eight pending authorizations, and a ninth evicts their oldest, so no one person's browser fills the table for everyone. The rotated-refresh record refuses new entries rather than evict, so a lineage rotating in a loop cannot push out the entry that catches it, and logs each miss at warn. One grant holds at most 1,024 of its 65,536 entries, so a grant rotating in a loop loses reuse detection for its own later tokens and leaves room for everyone else's.

### Header and Body Agreement

Where the `2026-07-28` revision mirrors body fields into headers, a request whose pair disagree gets the `400` and JSON-RPC code the spec assigns: routing on a header while the upstream executes the body turns one request into two. The revision header, `Authorization`, and each mirrored header may appear at most once, since a downstream reading another copy is request smuggling. The body is held to one reading for the same reason, since tailgate forwards the bytes it compared: in the message, `params`, and `params._meta`, a repeated member name, a name differing only in case from one tailgate reads, or an ill-formed string in a compared value is refused, and so is a `null` id, which would otherwise pass as a notification that owes no headers. The stdio transport reads every message through the same reader. A `Connection` header naming a header these checks read is refused, since a proxy deletes what it lists before forwarding.

### JSON-RPC Refusals

A `400` with a non-JSON-RPC body tells a probing client the server predates the stateless revision, which talks it into downgrading to weaker rules. Every refusal tailgate originates on an MCP path answers by status:

| Status | Body |
| --- | --- |
| `400` | JSON-RPC error naming the failed validation in the transport's own words. It describes the caller's own mistake, so it discloses nothing internal. The package-prefixed error goes only to the log. |
| `429` | Fixed JSON-RPC error naming neither the cap nor the command |
| Other | Status text only, since detail would name internals |

In `internal/router` this is structural: a refusal's status selects its body when the refusal is written, so a `400` leaves as JSON-RPC whichever step built it.

The OAuth endpoints answer in OAuth's grammar, since no client probes them for an MCP revision.

## Token and Log Handling

- Token tables key on HMAC-SHA256 digests, and code and pending-authorization tables on SHA-256 digests.
- Every authorization decision is logged, denials at warn so a warn-filtered operator still sees them. A refused token's reason says whether it was malformed, unknown, expired, revoked with its grant, or issued for another upstream. Its caller gets the same `401` for all five. Each grant logs its client, subject, and resource. Claims, codes, and tokens are never logged.
- Every decision, and every request line the router writes before one (discovery, authorization server, site, and unrouted paths), carries `client_addr`: the public client's address over Funnel, the tailnet peer's otherwise, and an empty string when it could not be recovered. Those request lines repeat the method and path cut to 32 and 256 bytes, so the size of a line does not grow with the request.
- `WWW-Authenticate` values are reduced to printable ASCII with quotes and backslashes escaped, blocking header splitting.
- Authorization-server forms cap at 64 KiB, and `/authorize` and `/token` answer `Cache-Control: no-store`.
- `debug` logs header names. `trace` logs values, but `Authorization`, `Proxy-Authorization`, and `Cookie` show only a scheme or cookie name and a 12-digit SHA-256 fingerprint. Any other header is logged as sent, so a secret in a custom header shows at trace.

## Departures From the Specs

Each of these is a SHOULD or a MAY that tailgate reads differently, on purpose.

| Spec | tailgate |
| --- | --- |
| Redirect automatically only to a trusted URI ([OAuth 2.1](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-13#section-7.12.2)) | Once a person answers the consent page, approving or denying redirects to the client. The page has already named where that goes, and a client that never hears of a denial waits for it. |
| Refuse an app scheme with no period ([OAuth 2.1](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-13#section-2.3.1)) | Accepted. The consent page warns that tailgate cannot tell which app opens the link. |
| Accept an uppercase scheme or host in `resource` (MCP) | Compared byte for byte, so no two spellings of a resource pass different checks. |
| Authenticate a client that publishes a key ([CIMD](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-00#section-6.2)) | A client whose document also lists `none` is served as a public client, bound by PKCE and refresh rotation. |
| Keep a client document under 5 KB, and follow its cache headers (CIMD) | Up to 16 KiB, cached for at least a minute and at most a day whatever the headers say. |

## Known Limitations

| Limitation | Detail |
| --- | --- |
| Revocation is per person | `/grants` revokes a person's own grant, its tokens, and the streams they have open at once. There is no RFC 7009 endpoint and no view of others' grants. To end all grants, stop tailgate, delete `state_dir/tokens.json`, and restart. |
| A lost refresh response costs the grant | A retry presents a rotated token, which revokes the grant. A grace window would serve a thief too. |
| Passkeys enroll on the host's say-so | With `state_dir`, a code from `tailgate enroll` is the only way in, so whoever runs commands as tailgate's user can add a passkey for anyone. Without it, the first passkey is trusted on first use and every restart reopens enrollment. |
| A client is trusted at its own origin | Whoever controls the `client_id` origin controls where its codes go. That is the draft's model, and consent shows the host. |
| Sessions do not survive a restart or reload | Bindings are in memory, so every session answers `404`, the signal to re-initialize. Only a caller whose token verifies can re-establish one. |
| On-disk credentials rest on file permissions | The node key, TLS key, and config file are owner-only and owned by tailgate's user or root, checked at startup, and the config file's directory is writable by no one else. A process at tailgate's uid is inside that boundary. `tsnet` cannot report state encryption on darwin, so there is none at rest there. |
| Process-group cleanup is Unix-only | Elsewhere a stdio child's grandchildren can outlive its session. |
| A suspended user may keep their grants | The [membership check](#tailnet-membership) looks for a device. Deleting a user removes theirs, but [suspending](https://tailscale.com/docs/features/sharing/how-to/remove-team-members) one keeps them, and Tailscale doesn't document whether they stay in other nodes' network maps. Delete the user or their devices, or remove them from `policy` and send `SIGHUP`. |
| A stolen refresh token can last | Under `tailnet+passkey` no fixed lifetime ends a grant in use. A thief who keeps refreshing holds it until the client presents its own rotated token, which revokes the grant, or the person revokes it at `/grants` or leaves the tailnet. |
| Claims are fixed at consent | A grant keeps the email and name it was approved with. Under `passkey`, removing someone from `consent.people` doesn't end their grants, so remove them from `policy` too. |
| Passkeys can be lost with `tokens.json` | A failed write keeps the file's passkeys and drops its grants. If the keychain refuses the update that marks it stale, or the file is deleted, passkeys go with it. Consent then refuses each person until the operator issues them a new code. |
| A relayed connection is the relaying member | `WhoIs` names the node a connection's address belongs to. Whoever reaches tailgate through a member's device, by a proxy, a port forward, a router that NATs onto the tailnet, or another account on a shared host, is that member. |
| A shared node's users reach `/authorize` | Sharing the node admits another tailnet's users to the consent page under their own identities. Only a tagged node is refused there, so policy is what keeps them from a grant. |

### Grants Persist Beside the Node Key

With `state_dir` set and the token key readable, grants and passkeys persist in `state_dir/tokens.json`:

- Written at `0600`. A file readable beyond its owner, or owned by anyone but tailgate's user or root, is not read: tailgate logs the error, moves the file aside as `tokens.json.unreadable`, and starts with empty tables.
- Holds each token only as its HMAC digest, beside grant metadata and public passkey records, so reading it yields no bearer.
- A keychain item, restricted by code signature to the binary that created it, holds the HMAC key and a generation counter.
- On Linux, a systemd credential holds the key instead, decrypted for tailgate's user alone and encrypted at rest under systemd's host key. A disk image or backup with both the credential and the host key reveals it, unless the credential is also bound to the machine's TPM2. The generation is in `state_dir/tokens.generation`, so a restore of both files by root or tailgate's user revives that backup's grants. See [Linux](deploying.md#linux).
- A MAC over tables and generation rejects any record tailgate did not write. The token tables of an older generation, such as a restored backup, are refused so it cannot revive a revoked grant. Its passkeys are still read, so a restored backup cannot drop a passkey that a later `--replace` did not.
- A failed write advances the generation past the file it leaves, so a restart takes that file's passkeys and none of its grants. If the keychain refuses that too, the file is removed.

A process that can read that keychain item or the node key already is tailgate on the tailnet. Without `state_dir` or a readable token key (Linux without the credential, `go install` builds, a locked keychain), grants and passkeys live in memory, and every restart sends clients back through consent. With `state_dir` set, each person then needs a new code.
