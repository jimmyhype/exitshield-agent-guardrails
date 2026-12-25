/**
 * Zero-dependency ExitShield x402 SDK & offline Ed25519 attestation verifier (v0.3.0).
 * Supports x402 v2 (`PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE`, CAIP-2),
 * legacy x402 v1 (`X-PAYMENT` / `X-PAYMENT-RESPONSE`), prepaid Bearer `exs_live_...` keys,
 * and optional 10/day free playground fallback for zero-config onboarding.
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

function utf8ToBase64(str) {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(str, "utf8").toString("base64");
  }
  const bytes = new TextEncoder().encode(str);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToUtf8(b64) {
  const normalized = String(b64).trim().replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  if (typeof Buffer !== "undefined") {
    return Buffer.from(padded, "base64").toString("utf8");
  }
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

/**
 * Decodes an x402 Base64 (or raw JSON) header such as `PAYMENT-REQUIRED` or `PAYMENT-RESPONSE`.
 * UTF-8 safe; returns `null` if empty or invalid.
 */
export function decodePaymentRequiredHeader(headerValue) {
  if (typeof headerValue !== "string") return null;
  const trimmed = headerValue.trim();
  if (!trimmed) return null;

  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed);
      return parsed && typeof parsed === "object" ? parsed : null;
    } catch {
      return null;
    }
  }

  try {
    const utf8 = base64ToUtf8(trimmed);
    const parsed = JSON.parse(utf8);
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * Encodes an x402 payment payload object (or raw JSON string) into UTF-8 safe Base64
 * suitable for the `PAYMENT-SIGNATURE` (v2) or `X-PAYMENT` (v1) HTTP header.
 */
export function encodePaymentSignatureHeader(payload) {
  if (typeof payload === "string") {
    const trimmed = payload.trim();
    if (!trimmed) return "";
    if (trimmed.startsWith("{")) {
      return utf8ToBase64(trimmed);
    }
    return trimmed;
  }
  if (!payload || typeof payload !== "object") {
    throw new TypeError("encodePaymentSignatureHeader expects a payment payload object or string");
  }
  return utf8ToBase64(JSON.stringify(payload));
}

/**
 * Selects the appropriate x402 request header name for a payment payload:
 * returns `"X-PAYMENT"` when the payload explicitly declares `{ x402Version: 1 }`,
 * and defaults to x402 v2 `"PAYMENT-SIGNATURE"` otherwise.
 */
export function selectX402HeaderName(paymentValue) {
  if (!paymentValue) return "PAYMENT-SIGNATURE";
  if (typeof paymentValue === "object") {
    return paymentValue.x402Version === 1 ? "X-PAYMENT" : "PAYMENT-SIGNATURE";
  }
  const decoded = decodePaymentRequiredHeader(String(paymentValue));
  if (decoded && decoded.x402Version === 1) {
    return "X-PAYMENT";
  }
  return "PAYMENT-SIGNATURE";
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
   * @param {string} [options.apiKey]              Prepaid Bearer exs_live_... key
   * @param {string|object} [options.paymentSignature] x402 v2 PAYMENT-SIGNATURE payload (or v1 auto-detected)
   * @param {string|object} [options.x402Payment]  Alias for paymentSignature (auto-selects X-PAYMENT for v1, PAYMENT-SIGNATURE for v2)
   * @param {function} [options.payX402]           Optional async callback(challenge, requestUrl) => paymentHeaderOrObject
   * @param {boolean} [options.usePlaygroundFallback] Default true when no apiKey/paymentSignature/x402Payment/payX402 configured
   * @param {typeof fetch} [options.fetchImpl]     Custom fetch (e.g. wrapped with @x402/fetch)
   */
  constructor(options = {}) {
    const env = typeof process !== "undefined" && process.env ? process.env : {};
    this.baseUrl = (options.baseUrl || env.EXITSHIELD_BASE_URL || DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.apiKey = options.apiKey ?? env.EXITSHIELD_API_KEY ?? "";

    const rawPayment =
      options.paymentSignature !== undefined
        ? options.paymentSignature
        : options.x402Payment !== undefined
          ? options.x402Payment
          : env.EXITSHIELD_PAYMENT_SIGNATURE || env.EXITSHIELD_X402_PAYMENT || "";

    this.paymentSignature = rawPayment;
    this.x402Payment = rawPayment;
    this.payX402 = options.payX402 ?? null;
    this.usePlaygroundFallback = options.usePlaygroundFallback ?? true;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.lastPaymentResponse = null;
  }

  _paymentHeaderEntry(paymentValue) {
    const headerName = selectX402HeaderName(paymentValue);
    const headerValue =
      typeof paymentValue === "object" && paymentValue !== null
        ? encodePaymentSignatureHeader(paymentValue)
        : String(paymentValue);
    return [headerName, headerValue];
  }

  _authHeaders(extra = {}) {
    const headers = { Accept: "application/json", ...extra };
    const payment = this.paymentSignature || this.x402Payment;
    if (this.apiKey) {
      headers.Authorization = `Bearer ${this.apiKey}`;
    } else if (payment) {
      const [headerName, headerValue] = this._paymentHeaderEntry(payment);
      headers[headerName] = headerValue;
    }
    return headers;
  }

  async _extract402Challenge(res) {
    const headerVal =
      (res.headers && typeof res.headers.get === "function"
        ? res.headers.get("payment-required")
        : "") || "";

    let bodyJson = null;
    try {
      bodyJson = await res.json();
    } catch {
      bodyJson = null;
    }

    const decodedHeader = headerVal ? decodePaymentRequiredHeader(headerVal) : null;
    if (decodedHeader && typeof decodedHeader === "object") {
      if (!decodedHeader.error && bodyJson && typeof bodyJson.error === "string") {
        return { ...decodedHeader, error: bodyJson.error };
      }
      return decodedHeader;
    }

    return bodyJson || { error: "x402 payment required ($0.04 USDC)" };
  }

  _capturePaymentResponse(res) {
    if (!res.headers || typeof res.headers.get !== "function") {
      this.lastPaymentResponse = null;
      return;
    }
    const rawResp =
      res.headers.get("payment-response") || res.headers.get("x-payment-response") || "";
    if (!rawResp) {
      this.lastPaymentResponse = null;
      return;
    }
    const decoded = decodePaymentRequiredHeader(rawResp);
    this.lastPaymentResponse = decoded || { raw: rawResp };
  }

  async _paidFetch(url, init = {}) {
    let res = await this.fetchImpl(url, {
      ...init,
      headers: this._authHeaders(init.headers || {}),
    });

    if (res.status === 402 && typeof this.payX402 === "function") {
      const challenge = await this._extract402Challenge(res);
      const paymentPayload = await this.payX402(challenge, url);
      if (paymentPayload) {
        const [headerName, headerValue] = this._paymentHeaderEntry(paymentPayload);
        res = await this.fetchImpl(url, {
          ...init,
          headers: {
            Accept: "application/json",
            ...(init.headers || {}),
            [headerName]: headerValue,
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
      const challenge = await this._extract402Challenge(res);
      throw new ExitShieldPaymentRequiredError(
        challenge.error || "Payment required ($0.04 USDC via x402 v2/v1 or prepaid exs_live_ API key)",
        challenge,
      );
    }

    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `ExitShield API error (HTTP ${res.status})`);
    }

    this._capturePaymentResponse(res);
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
    const hasPaidAuth = Boolean(
      this.apiKey || this.paymentSignature || this.x402Payment || this.payX402,
    );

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
