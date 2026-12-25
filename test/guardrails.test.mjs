import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  canonicalJsonStringify,
  decodePaymentRequiredHeader,
  encodePaymentSignatureHeader,
  ExitShieldBlockedError,
  ExitShieldClient,
  EXITSHIELD_DISCLAIMER,
  selectX402HeaderName,
  verifyAuditAttestation,
} from "../src/client.mjs";
import { createAgentKitExitShieldProvider, guardBaseTrade } from "../plugins/agentkit.mjs";
import { createExitShieldElizaPlugin, extractTokenFromText } from "../plugins/elizaos.mjs";
import { createSolanaExitGuardrail, wrapSwapWithExitShield } from "../plugins/solana-agent-kit.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function makeSignedAudit(overrides = {}) {
  const kp = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const pubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const audit = {
    service: "ExitShield x402",
    version: "0.3.0",
    chain: "solana",
    address: "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263",
    symbol: "BONK",
    verdict: "pass",
    riskScore: 0,
    exitSafetyScore: 100,
    flags: [],
    blockOrSlot: 484500123,
    timestampUtc: "2026-12-22T04:30:00.000Z",
    disclaimer: EXITSHIELD_DISCLAIMER,
    ...overrides,
  };

  const payload = {
    chain: audit.chain,
    address: audit.address,
    blockOrSlot: audit.blockOrSlot,
    timestampUtc: audit.timestampUtc,
    riskScore: audit.riskScore,
    exitSafetyScore: audit.exitSafetyScore,
    verdict: audit.verdict,
    flagCodes: audit.flags.map((f) => `${f.code}:${f.severity}:${f.riskPoints}`).sort(),
    disclaimer: audit.disclaimer,
  };
  const sig = new Uint8Array(
    await crypto.subtle.sign("Ed25519", kp.privateKey, new TextEncoder().encode(canonicalJsonStringify(payload))),
  );
  audit.attestation = {
    algorithm: "Ed25519",
    publicKeyHex: bytesToHex(pubRaw),
    signatureHex: bytesToHex(sig),
  };
  return audit;
}

test("server.json and package.json conform to v0.3.0 MCP Registry & npm publish requirements", () => {
  const spec = JSON.parse(fs.readFileSync(path.join(ROOT, "server.json"), "utf8"));
  assert.equal(spec.$schema, "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json");
  assert.equal(spec.name, "io.github.jimmyhype/exitshield-agent-guardrails");
  assert.equal(spec.version, "0.3.0");
  assert.ok(spec.description.length > 10 && spec.description.length <= 100, `description length ${spec.description.length} must be <= 100`);
  assert.equal(spec.remotes[0].type, "streamable-http");
  assert.equal(spec.remotes[0].url, "https://exitshield-x402.hype-support.workers.dev/mcp");

  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  assert.equal(pkg.version, "0.3.0");
  assert.deepEqual(pkg.files, ["bin", "plugins", "src", "LICENSE", "README.md", "server.json"]);
  assert.equal(pkg.publishConfig?.access, "public");
  assert.equal(pkg.bugs?.url, "https://github.com/jimmyhype/exitshield-agent-guardrails/issues");
});

test("decodePaymentRequiredHeader and encodePaymentSignatureHeader handle UTF-8 Base64, base64url, and raw JSON", () => {
  const sample = {
    x402Version: 2,
    resource: {
      url: "https://exitshield-x402.hype-support.workers.dev/api/v1/audit/solana/EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
      description: "ExitShield x402 — pure on-chain audit (€0.04)",
    },
    accepts: [
      { scheme: "exact", network: "eip155:8453", amount: "40000" },
    ],
  };

  const encoded = encodePaymentSignatureHeader(sample);
  assert.equal(typeof encoded, "string");
  assert.ok(!encoded.startsWith("{"));
  assert.deepEqual(decodePaymentRequiredHeader(encoded), sample);

  // Base64url variant without padding
  const b64url = encoded.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  assert.deepEqual(decodePaymentRequiredHeader(b64url), sample);

  // Raw JSON fallback
  assert.deepEqual(decodePaymentRequiredHeader(JSON.stringify(sample)), sample);

  // Invalid inputs safely return null
  assert.equal(decodePaymentRequiredHeader(""), null);
  assert.equal(decodePaymentRequiredHeader("not-valid-base64!!!"), null);
  assert.equal(decodePaymentRequiredHeader(null), null);

  // Header auto-selection
  assert.equal(selectX402HeaderName(encoded), "PAYMENT-SIGNATURE");
  assert.equal(selectX402HeaderName(encodePaymentSignatureHeader({ x402Version: 1, network: "base" })), "X-PAYMENT");
});

test("verifyAuditAttestation verifies valid Ed25519 signature and rejects tampered verdict", async () => {
  const audit = await makeSignedAudit();
  assert.equal(await verifyAuditAttestation(audit), true);
  assert.equal(await verifyAuditAttestation({ ...audit, verdict: "block" }), false);
});

test("ExitShieldClient handles x402 v2 PAYMENT-REQUIRED -> PAYMENT-SIGNATURE retry and captures PAYMENT-RESPONSE", async () => {
  const signedPass = await makeSignedAudit();
  const v2Challenge = {
    x402Version: 2,
    resource: { url: "https://exitshield-x402.hype-support.workers.dev/api/v1/audit/solana/BONK" },
    accepts: [
      {
        scheme: "exact",
        network: "eip155:8453",
        amount: "40000",
        asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        payTo: "0xD805A61848AB5c9254e02D5b959dF867279Ac53E",
      },
    ],
  };
  const v2Receipt = {
    success: true,
    transaction: "0xabc123settlementhash",
    network: "eip155:8453",
    payer: "0x1111111111111111111111111111111111111111",
  };

  let calls = 0;
  let receivedChallenge = null;
  let seenHeaders = null;

  const mockFetch = async (_url, init) => {
    calls++;
    seenHeaders = init?.headers || {};
    if (!seenHeaders["PAYMENT-SIGNATURE"]) {
      return new Response(JSON.stringify({ error: "Payment required (v2)" }), {
        status: 402,
        headers: {
          "Content-Type": "application/json",
          "PAYMENT-REQUIRED": encodePaymentSignatureHeader(v2Challenge),
        },
      });
    }
    return new Response(JSON.stringify(signedPass), {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "PAYMENT-RESPONSE": encodePaymentSignatureHeader(v2Receipt),
      },
    });
  };

  const client = new ExitShieldClient({
    fetchImpl: mockFetch,
    payX402: async (challenge) => {
      receivedChallenge = challenge;
      return encodePaymentSignatureHeader({
        x402Version: 2,
        accepted: challenge.accepts[0],
        payload: { signature: "0xsig" },
      });
    },
  });

  const res = await client.auditSolanaToken(signedPass.address);
  assert.equal(calls, 2);
  assert.equal(res.verdict, "pass");
  assert.equal(receivedChallenge.x402Version, 2);
  assert.equal(receivedChallenge.accepts[0].network, "eip155:8453");
  assert.ok(seenHeaders["PAYMENT-SIGNATURE"]);
  assert.equal(seenHeaders["X-PAYMENT"], undefined);
  assert.deepEqual(client.lastPaymentResponse, v2Receipt);
});

test("ExitShieldClient supports legacy x402 v1 X-PAYMENT fallback and captures X-PAYMENT-RESPONSE", async () => {
  const signedPass = await makeSignedAudit();
  const v1Receipt = {
    success: true,
    txHash: "0xlegacyv1txhash",
    network: "base",
  };

  let calls = 0;
  let seenRetryHeaders = null;

  const mockFetch = async (_url, init) => {
    calls++;
    const headers = init?.headers || {};
    if (!headers["X-PAYMENT"]) {
      return Response.json({ x402Version: 1, priceUsd: "0.04", accepts: [{ network: "base" }] }, { status: 402 });
    }
    seenRetryHeaders = headers;
    return new Response(JSON.stringify(signedPass), {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "X-PAYMENT-RESPONSE": encodePaymentSignatureHeader(v1Receipt),
      },
    });
  };

  const client = new ExitShieldClient({
    fetchImpl: mockFetch,
    payX402: async (challenge) => {
      assert.equal(challenge.x402Version, 1);
      return encodePaymentSignatureHeader({
        x402Version: 1,
        scheme: "exact",
        network: "base",
        payload: { signature: "0xv1sig" },
      });
    },
  });

  const res = await client.auditSolanaToken(signedPass.address);
  assert.equal(calls, 2);
  assert.equal(res.verdict, "pass");
  assert.ok(seenRetryHeaders["X-PAYMENT"]);
  assert.equal(seenRetryHeaders["PAYMENT-SIGNATURE"], undefined);
  assert.deepEqual(client.lastPaymentResponse, v1Receipt);
});

test("ExitShieldClient static paymentSignature vs v1 x402Payment selects correct header", async () => {
  const signedPass = await makeSignedAudit();
  const captured = [];

  const mockFetch = async (_url, init) => {
    captured.push(init?.headers || {});
    return Response.json(signedPass, { status: 200 });
  };

  const v2Payload = encodePaymentSignatureHeader({ x402Version: 2, payload: { sig: "0x2" } });
  const v2Client = new ExitShieldClient({ paymentSignature: v2Payload, fetchImpl: mockFetch });
  await v2Client.auditSolanaToken(signedPass.address);
  assert.equal(captured[0]["PAYMENT-SIGNATURE"], v2Payload);
  assert.equal(captured[0]["X-PAYMENT"], undefined);

  const v1Payload = encodePaymentSignatureHeader({ x402Version: 1, network: "base", payload: { sig: "0x1" } });
  const v1Client = new ExitShieldClient({ x402Payment: v1Payload, fetchImpl: mockFetch });
  await v1Client.auditSolanaToken(signedPass.address);
  assert.equal(captured[1]["X-PAYMENT"], v1Payload);
  assert.equal(captured[1]["PAYMENT-SIGNATURE"], undefined);
});

test("Solana Agent Kit guardrail allows pass mints and blocks Token-2022 traps", async () => {
  const passAudit = await makeSignedAudit({ verdict: "pass", riskScore: 0 });
  const blockAudit = await makeSignedAudit({
    address: "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo",
    verdict: "block",
    riskScore: 100,
    flags: [{ code: "SOL_PERMANENT_DELEGATE", severity: "critical", riskPoints: 60 }],
  });

  const mockFetch = async (url) => {
    const u = String(url);
    return Response.json(u.includes(blockAudit.address) ? blockAudit : passAudit, { status: 200 });
  };

  let swapsExecuted = 0;
  const guardedSwap = wrapSwapWithExitShield(
    async (mint, amount) => {
      swapsExecuted++;
      return { swapped: mint, amount };
    },
    { apiKey: "exs_live_test", fetchImpl: mockFetch, requireValidSignature: true },
  );

  const okOut = await guardedSwap(passAudit.address, 2.5);
  assert.equal(okOut.swapped, passAudit.address);
  assert.equal(swapsExecuted, 1);

  await assert.rejects(() => guardedSwap(blockAudit.address, 2.5), ExitShieldBlockedError);
  assert.equal(swapsExecuted, 1);

  const guardrail = createSolanaExitGuardrail({ apiKey: "exs_live_test", fetchImpl: mockFetch });
  const check = await guardrail.checkMint(blockAudit.address);
  assert.equal(check.allowTrade, false);
});

test("Coinbase AgentKit Base provider and guardBaseTrade enforce risk thresholds", async () => {
  const riskyBase = await makeSignedAudit({
    chain: "base",
    address: "0x2222222222222222222222222222222222222222",
    verdict: "block",
    riskScore: 95,
    flags: [{ code: "EVM_CONTRACT_PAUSED", severity: "critical", riskPoints: 85 }],
  });
  const safeBase = await makeSignedAudit({
    chain: "base",
    address: "0x940181a94A35A4569E4529A3CDfB74e38FD98631",
    verdict: "pass",
    riskScore: 10,
  });

  const mockFetch = async (url) => {
    const u = String(url).toLowerCase();
    return Response.json(u.includes("222222") ? riskyBase : safeBase, { status: 200 });
  };

  const provider = createAgentKitExitShieldProvider({ apiKey: "exs_live_test", fetchImpl: mockFetch });
  assert.equal(provider.supportsNetwork({ networkId: "base-mainnet" }), true);
  assert.equal(provider.supportsNetwork({ networkId: "ethereum-mainnet" }), false);

  const action = provider.getActions()[0];
  const decision = await action.invoke({ address: riskyBase.address });
  assert.equal(decision.allowTrade, false);

  const safeTrade = guardBaseTrade(async (addr) => `traded:${addr}`, {
    apiKey: "exs_live_test",
    fetchImpl: mockFetch,
  });
  assert.equal(await safeTrade(safeBase.address), `traded:${safeBase.address}`);
  await assert.rejects(() => safeTrade(riskyBase.address), ExitShieldBlockedError);
});

test("ElizaOS plugin extracts Solana & Base addresses and returns structured audit verdicts", async () => {
  assert.deepEqual(
    extractTokenFromText("Check 0x940181a94A35A4569E4529A3CDfB74e38FD98631 on Base"),
    { chain: "base", address: "0x940181a94A35A4569E4529A3CDfB74e38FD98631" },
  );
  assert.deepEqual(
    extractTokenFromText("Audit EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v before swap"),
    { chain: "solana", address: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v" },
  );

  const audit = await makeSignedAudit({ verdict: "warn", riskScore: 50 });
  const plugin = createExitShieldElizaPlugin({
    apiKey: "exs_live_test",
    fetchImpl: async () => Response.json(audit, { status: 200 }),
  });

  const action = plugin.actions[0];
  let replyText = "";
  const out = await action.handler(
    {},
    { content: { text: `Check ${audit.address}` } },
    {},
    {},
    async (msg) => {
      replyText = msg.text;
    },
  );
  assert.equal(out.ok, true);
  assert.equal(out.allowTrade, true);
  assert.match(replyText, /ExitShield \[WARN\]/);
});
