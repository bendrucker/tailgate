# tailgate

Inbound MCP gateway server that makes it simple to proxy multiple MCP servers from your [tailnet](https://tailscale.com/docs/concepts/tailnet), with OAuth required, accessible from anywhere on the public internet. Most commonly: the Claude and ChatGPT web/mobile apps.

The default setup needs nothing beyond Tailscale, which provides the public hostname, the TLS certificate, and the sign-in.

<p align="center">
  <a href="docs/architecture.md">
    <img src="docs/images/overview.svg" width="640" alt="Claude, on a phone or the web, calls tools through Tailscale Funnel. The calls reach tailgate, which runs on your machine as a node on your tailnet, requires OAuth, and passes them to your MCP servers, such as files and sqlite. You approve Claude from a browser on the same tailnet.">
  </a>
</p>

## Status

Tailgate is in active development. I use it daily with Claude and am fixing bugs quickly. But individual versions may change significantly and release notes and documentation will be light.

## Use Case

You have an MCP server running on a desktop machine, and you want to reach it from the Claude app on your phone. In reality, that means Anthropic's servers need to access your computer. Every Claude app, including mobile, [connects from Anthropic's cloud](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp).

IP allowlisting is useless here. [All Anthropic customers share the same addresses](https://platform.claude.com/docs/en/api/ip-addresses), and anybody can sign up for an account and point a Claude cloud session at your server. ChatGPT works the same way. OpenAI says an allowlist of its addresses identifies its network, ["not a specific user or workspace"](https://developers.openai.com/api/docs/guides/ip-addresses). If you're going to expose an MCP server this way, you should be prepared to adopt a full zero trust posture.

That's what Tailgate is for. It joins your tailnet as its own node and gets a public HTTPS hostname through [Tailscale Funnel](https://tailscale.com/docs/features/tailscale-funnel), so you don't need a domain or an open port. Every MCP request needs an OAuth token, wherever it comes from. You approve each client with a passkey, from a device on your tailnet, and each approval covers one server.

The alternative is a tunnel that goes in the other direction. [Anthropic](https://claude.com/docs/connectors/mcp-tunnels/overview) and [OpenAI](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels) each have one. You run their client inside your network, and it dials out to them. That's certainly an option, but each one only serves its own vendor, and Anthropic limits its tunnels in the Claude app to Enterprise organizations. It's also a different philosophy. A tunnel keeps your server off the internet. Tailgate puts it on the internet and secures it.

## Setup

You need a tailnet with [MagicDNS and HTTPS](https://tailscale.com/docs/how-to/set-up-https-certificates) turned on. Funnel also has to be allowed in your [tailnet policy file](https://tailscale.com/docs/features/tailscale-funnel):

```jsonc
"nodeAttrs": [{ "target": ["autogroup:member"], "attr": ["funnel"] }]
```

### Install

On an Apple silicon Mac, install the [signed release](docs/deploying.md#installing). Anywhere else, build it with Go:

```sh
go install github.com/bendrucker/tailgate@latest
```

The signed release saves approvals across restarts and upgrades. A Linux build does too when it runs under systemd with a [token key](docs/deploying.md#linux). Without one, it keeps them in memory, so you'll approve each client again whenever it restarts. A Mac build from source saves them until you install a different build.

### Configure

Save this as `tailgate.hujson`, with your own tailnet, email, and servers:

```jsonc
{
  "node": {
    "hostname": "tailgate",
    "tailnet": "example.ts.net",
    "state_dir": "/Users/you/.local/state/tailgate",
    "port": 443,
  },
  "upstreams": [
    // Tailgate runs this one itself.
    {
      "name": "files",
      "transport": "stdio",
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@2.5.0", "/Users/you/notes"],
    },
    // This one is already running on port 9000.
    { "name": "sqlite", "transport": "http", "url": "http://127.0.0.1:9000/mcp" },
    // ...
  ],
  "policy": [
    { "upstream": "files", "allow": [{ "email": "you@example.com" }] },
    { "upstream": "sqlite", "allow": [{ "email": "you@example.com" }] },
    // ...
  ],
}
```

`email` is your Tailscale login. A server with no policy is closed to everyone, including you. [Configuration](docs/deploying.md#configuration) covers the rest.

### Run

From the same directory:

```sh
chmod 600 tailgate.hujson
tailgate --open-login
```

Tailgate won't start if other users can read the config, since it can hold credentials for your servers.

`tailgate check` runs the same checks without joining the tailnet, so you or an agent can validate an edit before starting or reloading.

The first run opens your browser to add the node to your tailnet. Later runs don't need `--open-login`. The new hostname can take about ten minutes to show up in public DNS, so give it that long before you connect anything.

To keep it running, see [Running as a Service](docs/deploying.md#running-as-a-service).

### Enroll

Approving a client takes a passkey, so create yours before you connect one. Leave Tailgate running, and in another terminal, from the same directory:

```sh
tailgate enroll you@example.com
```

Open the link it prints on a device on your tailnet. Save the passkey somewhere that syncs, like iCloud Keychain or 1Password, so you can approve from your other devices.

<p align="center">
  <img src="docs/images/enroll.png" width="380" align="top" alt="Tailgate's enrollment page, opened from the link tailgate enroll prints. It names the signed-in person and offers to create a passkey.">
</p>

A build that keeps approvals in memory forgets the passkey on a restart too, so enroll again after one.

### Connect

In Claude, go to **Customize > Connectors**, click **Add custom connector**, and paste the server's URL:

```text
https://tailgate.example.ts.net/mcp/files
```

When you connect the server, Claude opens Tailgate's approval page. Your phone works for this too, as long as Tailscale is on.

<p align="center">
  <img src="docs/images/consent.png" width="380" align="top" alt="Tailgate's approval page. It names the client, the host that published its metadata document, where approving returns to, and the server the client wants, and says approving asks for the passkey.">
</p>

Repeat with `/mcp/sqlite` for the next server. `https://tailgate.example.ts.net/grants` lists what you've approved, with a button to revoke each one.

## Documentation

- [Architecture](docs/architecture.md): how a request gets from the client to your server, and how the OAuth flow works.
- [Deploying](docs/deploying.md): signed builds, configuration, running under launchd or systemd, and logging.
- [Security](docs/security.md): what Tailgate trusts, what it checks, and known limitations.
- [Development](docs/development.md): building and testing.
