# DSH Montrose MCP (unofficial)

An **unofficial** DeepSeek Harness (DSH) plugin that connects a Montrose brokerage account to the agent through Montrose's **official** MCP server at <https://mcp.montrose.io/>.

> **Not affiliated with Montrose.** This is a community plugin. It is not endorsed by, supported by, or otherwise connected to Montrose. You need your own Montrose account with MCP access enabled. Nothing here is investment advice.

## What it does

DSH's built-in MCP client speaks Streamable HTTP but does not implement OAuth. This bundle owns the Montrose OAuth grant and runs a local loopback forwarder that DSH's MCP manager connects to. The result is the normal `mcp__montrose__<tool>` tool set, with the bearer token added only on the local-to-Montrose hop.

It:

- Registers a dynamic OAuth client with Montrose and starts BankID sign-in with PKCE.
- Renews short-lived access tokens and stores the grant in DSH's credential store under `montrose-mcp/oauth`.
- Exposes `montrose_connection` for status, sign-in, reconnecting, or disconnecting.
- Gives the agent the Montrose tools for accounts, holdings, transactions, watchlists, price alerts, and trade tickets — subject to the account's Montrose permissions.

## Requirements

- DeepSeek Harness `>=0.2.2-rc.5 <0.3.0` (tested with `0.2.2-rc.5`) and Node `>=20.3`.
- A DSH profile with the `credentials` provider and `mcpManager` (the standard Web and Desktop profiles include both).
- A Montrose account with MCP access enabled at [Montrose Profile → MCP](https://app.montrose.io/profil/mcp).
- A browser for BankID sign-in.
- `pnpm` on `PATH` for DSH's plugin installer.

The plugin is pure JavaScript and requires no build step. The package name is `@jimmyflatting/montrose-mcp`; it is not published to npm yet, so install from GitHub.

## Install

### From the DSH Web UI

1. Open **Plugins** in the sidebar.
2. Choose **Add plugin** and enter `github:jimmyflatting/dsh-montrose-mcp` in the package field.
3. Install, then choose **Enable now** when the install finishes.

Restart DSH if the plugin does not appear or activate immediately.

### From the command line

```sh
dsh plugin --profile web add github:jimmyflatting/dsh-montrose-mcp
```

Use your own profile name instead of `web` when needed. To pin a specific commit for a reproducible install:

```sh
dsh plugin --profile web add github:jimmyflatting/dsh-montrose-mcp#<commit-sha>
```

Or install a local checkout:

```sh
git clone https://github.com/jimmyflatting/dsh-montrose-mcp.git
dsh plugin --profile web add ./dsh-montrose-mcp
```

The installed bundle is **Montrose MCP (unofficial)**. The plugin activates once it can inject `tools`, `credentials`, and `mcpManager`.

## Sign in

On first activation the plugin starts the Montrose sign-in and opens the browser. Finish the BankID login there.

- If no browser window opens, ask the agent to run `montrose_connection` with `action: "connect"` and open the link it returns.
- The sign-in link is valid for about 30 minutes. `connect` can reopen a waiting link or start a fresh one if it expired.
- After sign-in, the portfolio tools appear as `mcp__montrose__*`. `montrose_connection` with `action: "status"` reports the connection and tool count.

## What you can ask for

The Montrose tools cover accounts and holdings, credit, transaction history and today's orders, instrument search and trade tickets, watchlists, and price alerts.

Examples:

- “Pull my accounts and holdings.”
- “What are my largest positions?”
- “Show my transactions from last month.”
- “Search for X and prepare a Buy 1 ticket in my KF account.”
- “Show my watchlists.”
- “Set a price alert for X above 100 SEK.”
- “Disconnect Montrose.”

Important limits of the Montrose MCP tool set:

- **Trade tickets never place an order.** They create a draft that you review and approve in Montrose.
- A trade ticket covers **one instrument**. Use separate tickets for several instruments.
- Tickets default to a **Limit** order with no price set. Choose the price or order type in Montrose before approving.
- Watchlist and price-alert tools change your Montrose account when called. Price alerts are evaluated by Montrose, not by this plugin.
- There is no dedicated live-quote tool; a ticket shows the price.
- The connection cannot move money or transfer holdings.

## Disconnect

Ask the agent to run `montrose_connection` with `action: "disconnect"`. This removes the stored Montrose tokens and the live MCP connection while keeping the local OAuth client registration so the next sign-in is faster.

It does not revoke access in Montrose. Turn MCP access off under Montrose's profile settings to revoke it there. Uninstalling the bundle also does not delete the credential record; remove the `montrose-mcp/oauth` record from DSH's credential store to clear it.

## Options

The plugin has no settings panel. Override defaults under its row in the profile's `cordis.patch.yml`:

```yaml
- id: montrose-mcp
  config:
    autoOpenBrowser: false
    callbackPort: 33418
    mcpUrl: https://mcp.montrose.io/
```

- `autoOpenBrowser` (default `true`) opens the browser during startup and automatic re-authentication. An explicit `connect` action still opens the browser.
- `callbackPort` is the preferred loopback port for the OAuth callback. If it is in use, the plugin uses a free port and registers a new callback URL.
- `mcpUrl` is the Montrose MCP endpoint. Leave it at the default unless testing another deployment.

## Security and limits

- The forwarder binds only to `127.0.0.1`, and its path contains a random secret generated at each plugin start. Any local process that learns the URL can make requests while DSH runs.
- Tokens and the registered client secret are stored in DSH's credential store, not in the plugin configuration. They are readable by the same OS user, including agent shell commands.
- Sign-in follows Montrose's access rules. Montrose's MCP page states that access is valid for 90 days and can be stopped there at any time.
- Each installation dynamically registers its own OAuth client with Montrose. Montrose's gateway can block or rate-limit registration (HTTP 403/429); wait a few minutes and try `connect` again, and check that MCP access is enabled.
- The OAuth callback page is served only on loopback. It uses no scripts and displays only the provider's error text or the completion state.

## Development

The repository includes a mock end-to-end test that covers sign-in, token refresh, refresh-failure re-authentication, disconnect, and reconnect without contacting Montrose:

```sh
node test/plugin.test.mjs
```

## License

MIT. See [LICENSE](LICENSE).
