# tailgate

tailgate fronts [Model Context Protocol](https://modelcontextprotocol.io) servers behind Tailscale. It embeds a Tailscale node with [tsnet](https://tailscale.com/kb/1244/tsnet), exposes itself over [Funnel](https://tailscale.com/kb/1223/funnel), issues the OAuth tokens its clients present, and forwards only authorized calls to the MCP servers behind it. It stops identities tailgating their way into servers you exposed to the internet on purpose.

<p align="center">
  <img src="docs/images/topology.svg" width="800" alt="An MCP client on the public internet reaches the tailgate node through the Tailscale Funnel edge. A person's browser on the tailnet reaches the same node directly to approve the client. tailgate forwards authorized calls to HTTP, Unix-socket, and stdio MCP servers on the local machine.">
</p>

## Status

tailgate works end to end and fronts the author's own MCP servers for Claude and other clients. It is pre-1.0 because the [Client ID Metadata Document](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/) draft and MCP's authorization specification are still moving, and a change there can require a change here.

## Authorization

tailgate is both the OAuth authorization server and the resource server. A client identifies itself with a Client ID Metadata Document, an HTTPS URL that tailgate fetches, so nothing is registered and no client secret exists.

<p align="center">
  <img src="docs/images/authorization.svg" width="800" alt="Sequence of a first connection. The client's request without a token gets a 401 naming tailgate's metadata. The client sends the person's browser to /authorize. tailgate identifies the person from the tailnet connection, fetches the client's metadata document, and shows the consent page. The person approves with a passkey, the client redeems the code at /token, and its next request carries the bearer token.">
</p>

The client arrives over Funnel, and the person approving it must open the consent page from a device on the tailnet, where the connection says who they are. The tailnet names the device and can't say who is at it, so approving takes the person's passkey. The first approval enrolls one.

<p align="center">
  <img src="docs/images/consent-enroll.png" width="380" align="top" alt="The consent page on a first approval. It names the client, the host that published its metadata document, and the upstream, and says approving creates a passkey.">
  <img src="docs/images/consent-replace.png" width="380" align="top" alt="The consent page when the client already holds a token for the upstream. It offers to replace that token or keep both.">
</p>

Each token covers one upstream. `/grants` lists the tokens issued in a person's name and revokes them.

<p align="center">
  <img src="docs/images/grants.png" width="380" alt="The grants page, listing each connected client by upstream with a Revoke button.">
</p>

[Connecting Clients](docs/deploying.md#connecting-clients) walks through an approval, [Getting a Token](docs/deploying.md#getting-a-token) has every request in the exchange, and [Consent](docs/security.md#consent) covers what the passkey check verifies.

## Requests

<p align="center">
  <img src="docs/images/request.svg" width="800" alt="The checks a request to /mcp/name passes in order: origin, authenticate, authorize, session, body, protocol, then dispatch to the upstream with the client's token stripped. Each check shows the status it refuses with.">
</p>

tailgate keeps only an HMAC-SHA256 digest of each token. On every request it looks the bearer token up, checks that the token's audience is the requested upstream, and applies policy. It logs every allow and deny and strips the client's token before forwarding. [Request Pipeline](docs/architecture.md#request-pipeline) gives the order and the reasons for it.

tailgate speaks every MCP revision from [2024-11-05](https://modelcontextprotocol.io/specification/2024-11-05) through [2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28) and resolves each request's revision from its `MCP-Protocol-Version` header, because it controls neither the clients it serves nor the servers it fronts.

## Installing

```sh
go install github.com/bendrucker/tailgate@latest
```

- [`docs/deploying.md`](docs/deploying.md) covers everything between that and a serving node.
- [`docs/architecture.md`](docs/architecture.md) maps the internals.
- [`docs/security.md`](docs/security.md) states the trust boundaries and known limitations.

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
    // key expiry along with it. See Deployment.
    // "tags": ["tag:tailgate"],
  },
  "upstreams": [
    { "name": "github", "transport": "http", "url": "http://127.0.0.1:9000/mcp" },
    {
      // The server checks each connection's peer against tailgate's designated
      // requirement: identifier "dev.bendrucker.tailgate" and certificate leaf = H"<SHA-1>"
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
    { "upstream": "github", "allow": [ { "email": "you@example.com" } ] },
    { "upstream": "files", "allow": [ { "sub": "12345" } ] },
  ],
}
```

| Field | Meaning |
| --- | --- |
| `node.port` | A port Funnel supports: 443, 8443, or 10000 |
| `upstreams[].name` | The path segment and the OAuth audience, so a token minted for `/mcp/github` can't be replayed against `/mcp/files` |
| `upstreams[].socket` | Dials an HTTP upstream over that Unix-domain socket. `url` then supplies only the request path and `Host` header. See [Unix-Socket Upstreams](docs/deploying.md#unix-socket-upstreams) |
| `upstreams[].forward_identity` | Sends an HTTP upstream the caller's subject, email, and client ID in `X-Tailgate-` headers. See [Credential Stripping](docs/security.md#credential-stripping) |
| `upstreams[].uid`, `upstreams[].gid` | Run a stdio upstream's children as that user and group. Set both, and run tailgate with the privilege to change uid. See [Auth Before Spawn](docs/security.md#auth-before-spawn) |
| `policy` | Allow-only. An upstream with no rule is reachable by nobody, and every allow condition names a person by `sub` or `email`. See [Connecting Clients](docs/deploying.md#connecting-clients) |

The struct in [`internal/config/config.go`](internal/config/config.go) is the schema for everything else.

## Development

```sh
make build  # compile
make test   # go test -race
make fmt    # gofumpt and goimports
make lint   # golangci-lint, which runs go vet and staticcheck among others
make vuln   # govulncheck
make ci     # all of the above except fmt
```

`.tool-versions` pins golangci-lint, which `mise install` provides.

`make test` includes [Hegel](https://pkg.go.dev/hegel.dev/go/hegel) property tests, in the `*_property_test.go` files. Its engine is embedded in the Go module for Linux and Apple silicon. With `CI` set they use a fixed seed. Otherwise each run tries new inputs and saves any failure in `.hegel/`.
