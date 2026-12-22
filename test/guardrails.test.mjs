import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  canonicalJsonStringify,
  ExitShieldBlockedError,
  ExitShieldClient,
  EXITSHIELD_DISCLAIMER,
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
    version: "0.2.0",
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

test("server.json conforms to MCP Registry 2025-12-11 schema and <= 100 char description", () => {
  const spec = JSON.parse(fs.readFileSync(path.join(ROOT, "server.json"), "utf8"));
  assert.equal(spec.$schema, "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json");
  assert.equal(spec.name, "io.github.jimmyhype/exitshield-agent-guardrails");
  assert.equal(spec.version, "0.2.0");
  assert.ok(spec.description.length > 10 && spec.description.length <= 100, `description length ${spec.description.length} must be <= 100`);
  assert.equal(spec.remotes[0].type, "streamable-http");
  assert.equal(spec.remotes[0].url, "https://exitshield-x402.hype-support.workers.dev/mcp");
});

test("verifyAuditAttestation verifies valid Ed25519 signature and rejects tampered verdict", async () => {
  const audit = await makeSignedAudit();
  assert.equal(await verifyAuditAttestation(audit), true);
  assert.equal(await verifyAuditAttestation({ ...audit, verdict: "block" }), false);
});

test("ExitShieldClient retries HTTP 402 via payX402 callback", async () => {
  const signedPass = await makeSignedAudit();
  let calls = 0;
  const mockFetch = async (_url, init) => {
    calls++;
    if (!init?.headers?.["X-PAYMENT"]) {
      return Response.json({ x402Version: 1, priceUsd: "0.04", accepts: [] }, { status: 402 });
    }
    return Response.json(signedPass, { status: 200 });
  };

  const client = new ExitShieldClient({
    fetchImpl: mockFetch,
    payX402: async () => "mock-x402-signed-header",
  });
  const res = await client.auditSolanaToken(signedPass.address);
  assert.equal(calls, 2);
  assert.equal(res.verdict, "pass");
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
