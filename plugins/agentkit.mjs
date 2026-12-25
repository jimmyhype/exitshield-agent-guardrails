/**
 * Coinbase AgentKit (Base EVM) Pre-Trade Action Provider & Guardrail powered by ExitShield x402 (v0.3.0).
 * Inspects Base ERC-20 bytecode opcodes, ERC-1967 proxy slots, owner/paused state,
 * and live Uniswap V2 + Aerodrome WETH/USDC reserves & LP burn ratio before trade execution.
 */

import { ExitShieldClient } from "../src/client.mjs";

export function createAgentKitExitShieldProvider(options = {}) {
  const client = options.client || new ExitShieldClient(options);
  const blockOnVerdicts = options.blockOnVerdicts || ["block"];
  const maxRiskScore = typeof options.maxRiskScore === "number" ? options.maxRiskScore : 59;
  const requireValidSignature = options.requireValidSignature ?? false;

  async function checkBaseToken(address) {
    const audit = await client.auditBaseToken(address);
    const blocked = blockOnVerdicts.includes(audit.verdict) || audit.riskScore > maxRiskScore;
    return {
      allowTrade: !blocked,
      verdict: audit.verdict,
      riskScore: audit.riskScore,
      exitSafetyScore: audit.exitSafetyScore,
      flags: audit.flags,
      audit,
      reason: blocked
        ? `Blocked by ExitShield (${audit.verdict}, risk ${audit.riskScore}/100): ${audit.flags.map((f) => f.code).join(", ")}`
        : `Allowed (${audit.verdict}, risk ${audit.riskScore}/100)`,
    };
  }

  return {
    name: "exitshield-base-guardrail",
    supportsNetwork(network) {
      const id = String(network?.networkId || network?.chainId || network || "").toLowerCase();
      return id === "base" || id === "base-mainnet" || id === "8453" || id === "eip155:8453";
    },
    checkBaseToken,
    async assertSafeBaseToken(address) {
      return client.assertSafeToTrade("base", address, {
        blockOnVerdicts,
        maxRiskScore,
        requireValidSignature,
        expectedPublicKeyHex: options.expectedPublicKeyHex,
      });
    },
    getActions() {
      return [
        {
          name: "exitshield_audit_base_token",
          description:
            "Pure on-chain Base ERC-20 security & DEX liquidity exitability check via ExitShield x402 before executing a swap.",
          schema: {
            type: "object",
            properties: {
              address: { type: "string", description: "Base ERC-20 contract address (0x...)" },
            },
            required: ["address"],
          },
          invoke: async ({ address }) => checkBaseToken(address),
        },
      ];
    },
  };
}

/**
 * Wraps a Base trade/swap executor with mandatory ExitShield pre-trade verification.
 */
export function guardBaseTrade(tradeFn, options = {}) {
  const provider = createAgentKitExitShieldProvider(options);
  return async function guardedBaseTrade(tokenAddress, ...rest) {
    await provider.assertSafeBaseToken(tokenAddress);
    return tradeFn(tokenAddress, ...rest);
  };
}
