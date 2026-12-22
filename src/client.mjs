/**
 * Zero-dependency ExitShield x402 SDK & offline Ed25519 attestation verifier (v0.2.0).
 * Supports prepaid Bearer `exs_live_...` keys, x402 `X-PAYMENT` headers, and optional
 * 10/day free playground fallback for zero-config onboarding.
 */

export const DEFAULT_BASE_URL = "https://exitshield-x402.hype-support.workers.dev";
export const EXITSHIELD_DISCLAIMER =
  "Objective on-chain technical state check by Hype Support — not investment advice and not a 100% guarantee against rug-pulls or economic loss.";

export class ExitShieldBlockedError extends Error {
  constructor(message, audit) {
    super(message);
    this.name = "ExitShieldBlockedError";
    this.audit = audit;
  }
}

export class ExitShieldPaymentRequiredError extends Error {
  constructor(message, challenge) {
    super(message);
    this.name = "ExitShieldPaymentRequiredError";
    this.status = 402;
    this.challenge = challenge;
  }
}

export function canonicalJsonStringify(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJsonStringify(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  const pairs = [];
  for (const key of keys) {
    if (value[key] === undefined) continue;
    pairs.push(`${JSON.stringify(key)}:${canonicalJsonStringify(value[key])}`);
  }
  return `{${pairs.join(",")}}`;
}

function hexToBytes(hex) {
  const clean = String(hex).replace(/^0x/i, "");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Verifies an ExitShield Ed25519 signed audit attestation offline using Web Crypto.
 */
export async function verifyAuditAttestation(audit, expectedPublicKeyHex) {
  if (!audit || !audit.attestation || audit.attestation.algorithm !== "Ed25519") {
    return false;
  }
  const pubKeyHex = expectedPublicKeyHex || audit.attestation.publicKeyHex;
  if (!pubKeyHex || !audit.attestation.signatureHex) {
    return false;
  }

  const payload = {
    chain: audit.chain,
    address: audit.address,
    blockOrSlot: audit.blockOrSlot,
    timestampUtc: audit.timestampUtc,
    riskScore: audit.riskScore,
    exitSafetyScore: audit.exitSafetyScore,
    verdict: audit.verdict,
    flagCodes: (audit.flags || [])
      .map((f) => `${f.code}:${f.severity}:${f.riskPoints}`)
      .sort(),
    disclaimer: audit.disclaimer || EXITSHIELD_DISCLAIMER,
  };

  const canonicalBytes = new TextEncoder().encode(canonicalJsonStringify(payload));
  const pubKey = await crypto.subtle.importKey(
    "raw",
    hexToBytes(pubKeyHex),
    "Ed25519",
    false,
    ["verify"],
  );
  return crypto.subtle.verify(
    "Ed25519",
    pubKey,
    hexToBytes(audit.attestation.signatureHex),
    canonicalBytes,
  );
}

export class ExitShieldClient {
  /**
   * @param {object} [options]
   * @param {string} [options.baseUrl]
   * @param {string} [options.apiKey]           Prepaid Bearer exs_live_... key
   * @param {string} [options.x402Payment]      x402 X-PAYMENT header payload
   * @param {function} [options.payX402]        Optional async callback(challenge, requestUrl) => xPaymentHeader
   * @param {boolean} [options.usePlaygroundFallback] Default true when no apiKey/x402Payment configured
   * @param {typeof fetch} [options.fetchImpl]
   */
  constructor(options = {}) {
    this.baseUrl = (options.baseUrl || process.env.EXITSHIELD_BASE_URL || DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.apiKey = options.apiKey ?? process.env.EXITSHIELD_API_KEY ?? "";
    this.x402Payment = options.x402Payment ?? process.env.EXITSHIELD_X402_PAYMENT ?? "";
    this.payX402 = options.payX402 ?? null;
    this.usePlaygroundFallback = options.usePlaygroundFallback ?? true;
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  _authHeaders(extra = {}) {
    const headers = { Accept: "application/json", ...extra };
    if (this.apiKey) {
      headers.Authorization = `Bearer ${this.apiKey}`;
    } else if (this.x402Payment) {
      headers["X-PAYMENT"] = this.x402Payment;
    }
    return headers;
  }

  async _paidFetch(url, init = {}) {
    let res = await this.fetchImpl(url, {
      ...init,
      headers: this._authHeaders(init.headers || {}),
    });

    if (res.status === 402 && typeof this.payX402 === "function") {
      const challenge = await res.json();
      const xPayment = await this.payX402(challenge, url);
      if (xPayment) {
        res = await this.fetchImpl(url, {
          ...init,
          headers: {
            Accept: "application/json",
            ...(init.headers || {}),
            "X-PAYMENT": xPayment,
          },
        });
      } else {
        throw new ExitShieldPaymentRequiredError(
          challenge.error || "x402 payment required ($0.04 USDC)",
          challenge,
        );
      }
    }

    if (res.status === 402) {
      const challenge = await res.json();
      throw new ExitShieldPaymentRequiredError(
        challenge.error || "Payment required ($0.04 USDC via x402 or prepaid exs_live_ API key)",
        challenge,
      );
    }

    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `ExitShield API error (HTTP ${res.status})`);
    }
    return data;
  }

  async auditPlayground(chain, address) {
    const res = await this.fetchImpl(`${this.baseUrl}/api/playground/audit`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ chain, address }),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `Playground audit failed (HTTP ${res.status})`);
    }
    return data;
  }

  async auditToken(chain, address) {
    const normalizedChain = String(chain).toLowerCase();
    const hasPaidAuth = Boolean(this.apiKey || this.x402Payment || this.payX402);

    if (!hasPaidAuth && this.usePlaygroundFallback) {
      return this.auditPlayground(normalizedChain, address);
    }

    const path =
      normalizedChain === "solana"
        ? `/api/v1/audit/solana/${encodeURIComponent(address)}`
        : `/api/v1/audit/base/${encodeURIComponent(address)}`;

    return this._paidFetch(`${this.baseUrl}${path}`, { method: "GET" });
  }

  async auditSolanaToken(mint) {
    return this.auditToken("solana", mint);
  }

  async auditBaseToken(address) {
    return this.auditToken("base", address);
  }

  async batchExitCheck(tokens) {
    return this._paidFetch(`${this.baseUrl}/api/v1/audit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ tokens }),
    });
  }

  /**
   * Evaluates a token against guardrail thresholds and throws ExitShieldBlockedError if unsafe.
   */
  async assertSafeToTrade(chain, address, policy = {}) {
    const blockOnVerdicts = policy.blockOnVerdicts || ["block"];
    const maxRiskScore = typeof policy.maxRiskScore === "number" ? policy.maxRiskScore : 59;
    const requireValidSignature = policy.requireValidSignature ?? false;

    const audit = await this.auditToken(chain, address);

    if (requireValidSignature) {
      const sigOk = await verifyAuditAttestation(audit, policy.expectedPublicKeyHex);
      if (!sigOk) {
        throw new ExitShieldBlockedError(
          `ExitShield attestation signature verification failed for ${chain}:${address}`,
          audit,
        );
      }
    }

    if (blockOnVerdicts.includes(audit.verdict) || audit.riskScore > maxRiskScore) {
      const flagSummary = (audit.flags || []).map((f) => f.code).join(", ") || "risk threshold exceeded";
      throw new ExitShieldBlockedError(
        `ExitShield BLOCKED trade on ${chain}:${address} (verdict=${audit.verdict}, riskScore=${audit.riskScore}/100, flags=[${flagSummary}])`,
        audit,
      );
    }

    return audit;
  }
}

export function createExitShieldClient(options) {
  return new ExitShieldClient(options);
}
