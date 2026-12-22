# ExitShield Agent Guardrails (`v0.2.0`) — by Hype Support

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-jimmyhype-exitshield-agent-guardrails-bb0d1520/badge.svg)](https://www.tensorblock.co/mcp/servers/github-jimmyhype-exitshield-agent-guardrails-bb0d1520)

Zero-dependency **MCP stdio bridge**, **Ed25519 attestation verifier**, and drop-in **pre-trade token exitability guardrails** for **ElizaOS**, **Solana Agent Kit**, and **Coinbase AgentKit**, powered by **[ExitShield x402](https://exitshield-x402.hype-support.workers.dev)**.

## Why Pre-Trade Exitability Guardrails?

Autonomous DeFi trading agents on **Solana** and **Base** can lose capital on a single swap into a Token-2022 `nonTransferable` mint, an active `permanentDelegate`, an extreme `transferFeeConfig`, a `freezeAuthority` honeypot, a `paused()` ERC-20, an upgradeable proxy, or an illiquid pool.

ExitShield x402 runs **100% pure on-chain RPC inspection** (zero GoPlus/DexScreener resale) and returns a deterministic `riskScore` (`0..100`), `verdict` (`pass | warn | block`), concrete `flags[]`, block/slot height, and an **Ed25519-signed attestation**.

- **10 Free Checks/Day**: Out-of-the-box playground fallback (`POST /api/playground/audit`) with zero signup.
- **Native x402 (`$0.04 USDC/call`)**: Supports **Base**, **Polygon**, and **Solana** USDC via PayAI Facilitator.
- **Zero-KYC Prepaid USDC Credits**: `$9` (300 audits) or `$29` (1,200 audits) via Solana, Base, or Polygon USDC at `https://exitshield-x402.hype-support.workers.dev`.

## Quickstart: Remote MCP (Claude Desktop / Cursor / Windsurf / Cline)

Connect directly to the Remote Streamable HTTP MCP server at `https://exitshield-x402.hype-support.workers.dev/mcp` (or use the zero-dependency stdio bridge):

```json
{
  "mcpServers": {
    "exitshield-x402": {
      "command": "npx",
      "args": ["-y", "github:jimmyhype/exitshield-agent-guardrails"],
      "env": {
        "EXITSHIELD_MCP_URL": "https://exitshield-x402.hype-support.workers.dev/mcp",
        "EXITSHIELD_API_KEY": "exs_live_YOUR_PREPAID_KEY"
      }
    }
  }
}
```

Exposed MCP tools (`initialize` and `tools/list` are 100% free):
- `audit_solana_token` (`{ mint }`)
- `audit_base_token` (`{ address }`)
- `batch_exit_check` (`{ tokens: [{ chain, address }] }`, up to 5 tokens)

## Drop-In Framework Guardrails

### 1. ElizaOS Plugin (`plugins/elizaos.mjs`)

```js
import { exitShieldPlugin } from "exitshield-agent-guardrails/plugins/elizaos.mjs";

export const character = {
  name: "SolBaseTrader",
  plugins: [exitShieldPlugin],
};
```

### 2. Solana Agent Kit Wrapper (`plugins/solana-agent-kit.mjs`)

```js
import { wrapSwapWithExitShield } from "exitshield-agent-guardrails/plugins/solana-agent-kit.mjs";

const safeSwap = wrapSwapWithExitShield(agent.trade.bind(agent), {
  apiKey: process.env.EXITSHIELD_API_KEY,
  blockOnVerdicts: ["block"],
  requireValidSignature: true,
});

await safeSwap("DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263", 1.0);
```

### 3. Coinbase AgentKit Action Provider (`plugins/agentkit.mjs`)

```js
import { createAgentKitExitShieldProvider, guardBaseTrade } from "exitshield-agent-guardrails/plugins/agentkit.mjs";

const exitShield = createAgentKitExitShieldProvider({
  apiKey: process.env.EXITSHIELD_API_KEY,
  maxRiskScore: 55,
});

const safeBaseSwap = guardBaseTrade(executeBaseSwap, {
  apiKey: process.env.EXITSHIELD_API_KEY,
});
```

## Offline Ed25519 Signature Verification

```js
import { ExitShieldClient, verifyAuditAttestation } from "exitshield-agent-guardrails";

const client = new ExitShieldClient(); // uses 10/day free playground if no key set
const audit = await client.auditSolanaToken("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v");
const valid = await verifyAuditAttestation(audit);
console.log({ verdict: audit.verdict, riskScore: audit.riskScore, valid });
```

## Testing

```bash
npm test
```

## Disclaimer

Objective on-chain technical state check by Hype Support — not investment advice and not a 100% guarantee against rug-pulls or economic loss.
