/**
 * Solana Agent Kit Pre-Swap Exitability Guardrail powered by ExitShield x402 (v0.2.0).
 * Protects Solana trading agents against Token-2022 permanentDelegate, nonTransferable,
 * defaultAccountState=frozen, high transferFeeConfig bps, transferHook, and freezeAuthority traps.
 */

import { ExitShieldClient } from "../src/client.mjs";

export function createSolanaExitGuardrail(options = {}) {
  const client = options.client || new ExitShieldClient(options);
  const blockOnVerdicts = options.blockOnVerdicts || ["block"];
  const maxRiskScore = typeof options.maxRiskScore === "number" ? options.maxRiskScore : 59;
  const requireValidSignature = options.requireValidSignature ?? false;

  return {
    name: "exitshield_audit_solana_token",
    description:
      "Audit a Solana SPL or Token-2022 mint on-chain before swapping to verify exitability and token extensions.",
    async checkMint(mint) {
      const audit = await client.auditSolanaToken(mint);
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
    },
    async assertSafeMint(mint) {
      return client.assertSafeToTrade("solana", mint, {
        blockOnVerdicts,
        maxRiskScore,
        requireValidSignature,
        expectedPublicKeyHex: options.expectedPublicKeyHex,
      });
    },
  };
}

/**
 * Wraps any Solana Agent Kit trade/swap function (`(outputMint, ...rest) => Promise<T>`)
 * so trades automatically abort with ExitShieldBlockedError if ExitShield returns a blocked verdict.
 */
export function wrapSwapWithExitShield(swapFn, options = {}) {
  const guardrail = createSolanaExitGuardrail(options);
  const extractMint =
    typeof options.extractMint === "function"
      ? options.extractMint
      : (firstArg) => {
          if (typeof firstArg === "string") return firstArg;
          if (firstArg && typeof firstArg.toBase58 === "function") return firstArg.toBase58();
          if (firstArg && typeof firstArg.outputMint === "string") return firstArg.outputMint;
          if (firstArg && typeof firstArg.mint === "string") return firstArg.mint;
          throw new Error("wrapSwapWithExitShield could not extract Solana outputMint from arguments");
        };

  return async function guardedSolanaSwap(...args) {
    const mint = extractMint(args[0], args);
    const audit = await guardrail.assertSafeMint(mint);
    const swapResult = await swapFn(...args);
    return options.returnAuditEnvelope ? { swapResult, exitShieldAudit: audit } : swapResult;
  };
}
