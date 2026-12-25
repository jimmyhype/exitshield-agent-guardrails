/**
 * ElizaOS Pre-Trade Exitability Guardrail Plugin for ExitShield x402 (v0.3.0).
 * Drop into `character.plugins = [exitShieldPlugin]` to audit Solana (SPL/Token-2022)
 * and Base (EVM) tokens before executing swaps.
 */

import { ExitShieldClient } from "../src/client.mjs";

const BASE_ADDR_RE = /\b(0x[a-fA-F0-9]{40})\b/;
const SOL_ADDR_RE = /\b([1-9A-HJ-NP-Za-km-z]{32,44})\b/;

export function extractTokenFromText(text) {
  const input = String(text || "");
  const evmMatch = input.match(BASE_ADDR_RE);
  if (evmMatch && evmMatch[1]) {
    return { chain: "base", address: evmMatch[1] };
  }
  const solMatch = input.match(SOL_ADDR_RE);
  if (solMatch && solMatch[1] && !solMatch[1].startsWith("0x")) {
    return { chain: "solana", address: solMatch[1] };
  }
  return null;
}

export function createExitShieldElizaPlugin(options = {}) {
  const getClient = (runtime) => {
    const runtimeKey =
      typeof runtime?.getSetting === "function" ? runtime.getSetting("EXITSHIELD_API_KEY") : "";
    const runtimeUrl =
      typeof runtime?.getSetting === "function" ? runtime.getSetting("EXITSHIELD_BASE_URL") : "";
    const runtimePaymentSig =
      typeof runtime?.getSetting === "function"
        ? runtime.getSetting("EXITSHIELD_PAYMENT_SIGNATURE") || runtime.getSetting("EXITSHIELD_X402_PAYMENT")
        : "";
    return new ExitShieldClient({
      ...options,
      apiKey: options.apiKey || runtimeKey || process.env.EXITSHIELD_API_KEY || "",
      paymentSignature:
        options.paymentSignature ||
        options.x402Payment ||
        runtimePaymentSig ||
        process.env.EXITSHIELD_PAYMENT_SIGNATURE ||
        process.env.EXITSHIELD_X402_PAYMENT ||
        "",
      baseUrl: options.baseUrl || runtimeUrl || process.env.EXITSHIELD_BASE_URL,
    });
  };

  const auditAction = {
    name: "EXITSHIELD_AUDIT_TOKEN",
    similes: ["AUDIT_TOKEN", "CHECK_RUG", "EXIT_CHECK", "VERIFY_TOKEN_SAFETY"],
    description:
      "Run a pure on-chain ExitShield x402 pre-trade security & exitability audit on a Solana (SPL/Token-2022) or Base (EVM) token address.",
    validate: async (_runtime, message) => {
      const text = message?.content?.text || "";
      return extractTokenFromText(text) !== null;
    },
    handler: async (runtime, message, _state, _opts, callback) => {
      const target = extractTokenFromText(message?.content?.text || "");
      if (!target) {
        if (callback) await callback({ text: "No valid Solana mint or Base 0x address found in message." });
        return { ok: false, error: "No token address detected" };
      }

      const client = getClient(runtime);
      const audit = await client.auditToken(target.chain, target.address);
      const allowTrade = audit.verdict !== "block";
      const summary =
        `ExitShield [${audit.verdict.toUpperCase()}] ${audit.chain.toUpperCase()} ${audit.symbol || audit.address} — ` +
        `Risk ${audit.riskScore}/100 | Flags: ${audit.flags.map((f) => f.code).join(", ") || "none"}.\n` +
        `${audit.disclaimer}`;

      if (callback) {
        await callback({ text: summary, data: { allowTrade, audit } });
      }
      return { ok: true, allowTrade, audit };
    },
    examples: [
      [
        {
          user: "{{user1}}",
          content: { text: "Audit Solana token 2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo before buying" },
        },
        {
          user: "{{agent}}",
          content: { text: "Running ExitShield x402 on-chain exitability audit...", action: "EXITSHIELD_AUDIT_TOKEN" },
        },
      ],
    ],
  };

  const guardrailProvider = {
    name: "exitShieldGuardrailProvider",
    get: async (runtime, message) => {
      const target = extractTokenFromText(message?.content?.text || "");
      if (!target) return "";
      try {
        const client = getClient(runtime);
        const audit = await client.auditToken(target.chain, target.address);
        return `EXITSHIELD_PRETRADE_GUARDRAIL: ${target.chain}:${target.address} verdict=${audit.verdict.toUpperCase()} riskScore=${audit.riskScore}/100 flags=[${audit.flags.map((f) => f.code).join(",")}]`;
      } catch {
        return "";
      }
    },
  };

  return {
    name: "exitshield-x402",
    description: "Pure on-chain Solana & Base pre-trade exitability guardrails powered by ExitShield x402.",
    actions: [auditAction],
    providers: [guardrailProvider],
  };
}

export const exitShieldPlugin = createExitShieldElizaPlugin();
export default exitShieldPlugin;
