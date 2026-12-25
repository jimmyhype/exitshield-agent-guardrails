# ExitShield Agent Guardrails (`v0.3.0`) — by Hype Support

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-jimmyhype-exitshield-agent-guardrails-bb0d1520/badge.svg)](https://www.tensorblock.co/mcp/servers/github-jimmyhype-exitshield-agent-guardrails-bb0d1520)

Zero-dependency **x402 v2 + v1 dual-stack SDK**, **MCP stdio bridge**, **Ed25519 attestation verifier**, and drop-in **pre-trade token exitability guardrails** for **ElizaOS**, **Solana Agent Kit**, and **Coinbase AgentKit**, powered by **[ExitShield x402](https://exitshield-x402.hype-support.workers.dev)**.

## Why Pre-Trade Exitability Guardrails?

Autonomous DeFi trading agents on **Solana** and **Base** can lose capital on a single swap into a Token-2022 `nonTransferable` mint, an active `permanentDelegate`, an extreme `transferFeeConfig`, a `freezeAuthority` honeypot, a `paused()` ERC-20, an upgradeable proxy, or an illiquid pool.

ExitShield x402 runs **100% pure on-chain RPC inspection** (zero GoPlus/DexScreener resale) and returns a deterministic `riskScore` (`0..100`), `verdict` (`pass | warn | block`), concrete `flags[]`, block/slot height, and an **Ed25519-signed attestation**.

- **x402 v2 Primary + v1 Dual-Stack (`$0.04 USDC/call`)**: Native **x402 v2** (`PAYMENT-REQUIRED`, `PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE`, CAIP-2 `eip155:8453`, `eip155:137`, `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`) via PayAI Facilitator, with seamless legacy **x402 v1** (`X-PAYMENT`) fallback.
- **10 Free Checks/Day**: Out-of-the-box playground fallback (`POST /api/playground/audit`) with zero signup.
- **Zero-KYC 1-Click Prepaid USDC Credits**: `$9` (300 audits) or `$29` (1,200 audits) via 1-click MetaMask/Rabby (Base/Polygon) or Phantom (Solana) at `https://exitshield-x402.hype-support.workers.dev` (anti-drainer: exact `transfer()` / `TransferChecked` only — zero `approve()`).

## Quickstart: Remote MCP (`GET /mcp` + `POST /mcp`)

Connect directly to the Remote Streamable HTTP MCP server at `https://exitshield-x402.hype-support.workers.dev/mcp` (`GET /mcp` returns free server capabilities; `POST /mcp` serves JSON-RPC 2.0) — or use the zero-dependency stdio bridge in Claude Desktop, Cursor, Windsurf, or Cline:

```json
{
  "mcpServers": {
    "exitshield-x402": {
      "command": "npx",
      "args": ["-y", "-p", "exitshield-agent-guardrails", "exitshield-mcp"],
      "env": {
        "EXITSHIELD_MCP_URL": "https://exitshield-x402.hype-support.workers.dev/mcp",
        "EXITSHIELD_API_KEY": "exs_live_YOUR_PREPAID_KEY"
      }
    }
  }
}
```

You can also authenticate the stdio bridge with x402 v2 (`EXITSHIELD_PAYMENT_SIGNATURE`) or legacy v1 (`EXITSHIELD_X402_PAYMENT`); the bridge auto-selects `PAYMENT-SIGNATURE` (v2 default) or `X-PAYMENT` (when the payload declares `{ x402Version: 1 }`).

Exposed MCP tools (`GET /mcp`, `initialize`, `tools/list`, and `ping` are 100% free):
- `audit_solana_token` (`{ mint }`)
- `audit_base_token` (`{ address }`)
- `batch_exit_check` (`{ tokens: [{ chain, address }] }`, up to 5 tokens)

## Using with x402 v2 (`@x402/fetch` or Custom `payX402` Signer)

### Option A: Official `@x402/fetch` Integration

Pass an `@x402/fetch`-wrapped `fetch` directly into `ExitShieldClient` with `usePlaygroundFallback: false` so paid routes automatically handle `PAYMENT-REQUIRED` -> `PAYMENT-SIGNATURE` -> `PAYMENT-RESPONSE`:

```js
import { wrapFetchWithPayment } from "@x402/fetch";
import { ExitShieldClient } from "exitshield-agent-guardrails";

const fetchWithPayment = wrapFetchWithPayment(fetch, yourX402Client);

const client = new ExitShieldClient({
  fetchImpl: fetchWithPayment,
  usePlaygroundFallback: false,
});

const audit = await client.auditSolanaToken("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v");
console.log({
  verdict: audit.verdict,
  riskScore: audit.riskScore,
  settlement: client.lastPaymentResponse, // decoded PAYMENT-RESPONSE receipt (txHash, network, payer)
});
```

### Option B: Custom `payX402` Callback & Base64 Helpers

`ExitShieldClient` decodes the HTTP `402` `PAYMENT-REQUIRED` header automatically (falling back to the JSON body for v1 servers), retries with `PAYMENT-SIGNATURE` (or `X-PAYMENT` if the signed payload has `{ x402Version: 1 }`), and stores the decoded `PAYMENT-RESPONSE` / `X-PAYMENT-RESPONSE` receipt on `client.lastPaymentResponse`:

```js
import {
  ExitShieldClient,
  decodePaymentRequiredHeader,
  encodePaymentSignatureHeader,
} from "exitshield-agent-guardrails";

const client = new ExitShieldClient({
  payX402: async (challenge, requestUrl) => {
    // challenge is decoded from PAYMENT-REQUIRED (v2) with CAIP-2 accepts (eip155:8453, eip155:137, solana:...)
    const signedPayload = await signX402V2Payment(challenge, requestUrl);
    return encodePaymentSignatureHeader(signedPayload); // UTF-8 safe Base64
  },
});

const audit = await client.auditBaseToken("0x940181a94A35A4569E4529A3CDfB74e38FD98631");
console.log("Receipt:", client.lastPaymentResponse);
```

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
