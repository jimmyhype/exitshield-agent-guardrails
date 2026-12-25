#!/usr/bin/env node
/**
 * Zero-dependency MCP stdio-to-Streamable-HTTP bridge for ExitShield x402 (v0.3.0).
 * Connects Claude Desktop, Cursor, Windsurf, or Cline over stdio to:
 *   https://exitshield-x402.hype-support.workers.dev/mcp
 *
 * Environment variables:
 *   EXITSHIELD_MCP_URL           (optional; defaults to https://exitshield-x402.hype-support.workers.dev/mcp)
 *   EXITSHIELD_API_KEY           (optional; prepaid Bearer exs_live_... API key)
 *   EXITSHIELD_PAYMENT_SIGNATURE (optional; x402 v2 PAYMENT-SIGNATURE Base64 payload)
 *   EXITSHIELD_X402_PAYMENT      (optional; x402 v2/v1 payment payload; auto-detects PAYMENT-SIGNATURE vs X-PAYMENT)
 */

import readline from "node:readline";
import { selectX402HeaderName } from "../src/client.mjs";

const MCP_URL =
  process.env.EXITSHIELD_MCP_URL || "https://exitshield-x402.hype-support.workers.dev/mcp";
const API_KEY = process.env.EXITSHIELD_API_KEY || "";
const PAYMENT_PAYLOAD =
  process.env.EXITSHIELD_PAYMENT_SIGNATURE || process.env.EXITSHIELD_X402_PAYMENT || "";

function buildHeaders() {
  const headers = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };
  if (API_KEY) {
    headers.Authorization = `Bearer ${API_KEY}`;
  } else if (PAYMENT_PAYLOAD) {
    const headerName = selectX402HeaderName(PAYMENT_PAYLOAD);
    headers[headerName] = PAYMENT_PAYLOAD;
  }
  return headers;
}

const rl = readline.createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
});

rl.on("line", async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;

  let msg;
  try {
    msg = JSON.parse(trimmed);
  } catch {
    process.stdout.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error" },
      }) + "\n",
    );
    return;
  }

  try {
    const res = await fetch(MCP_URL, {
      method: "POST",
      headers: buildHeaders(),
      body: JSON.stringify(msg),
    });

    if (res.status === 202 || msg.id === undefined) {
      return;
    }

    const bodyText = await res.text();
    if (bodyText.trim()) {
      process.stdout.write(bodyText.trim() + "\n");
    }
  } catch (err) {
    if (msg.id !== undefined) {
      process.stdout.write(
        JSON.stringify({
          jsonrpc: "2.0",
          id: msg.id,
          error: {
            code: -32000,
            message: `Bridge network error: ${err instanceof Error ? err.message : String(err)}`,
          },
        }) + "\n",
      );
    }
  }
});
