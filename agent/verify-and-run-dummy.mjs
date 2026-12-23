#!/usr/bin/env node
// The ONLY execution path in the demo.
//
// Loads a signed reply, runs the full verification chain (signature, challenge,
// envelope hash, card id/nonce, expiry, nonce ledger, decision), consumes the
// nonce BEFORE executing, and only on a full pass "executes" the dummy action
// by appending to state/dummy-executed.txt (card id + envelope hash + action
// hash — never the plaintext). Any failure = refuse, nothing runs, a reason is
// logged (no plaintext logged).
//
// Usage:
//   node agent/verify-and-run-dummy.mjs --reply state/replies/<card_id>.json
//   node agent/verify-and-run-dummy.mjs --card-id <uuid> [--reply <file>]
//        [--state-dir DIR] [--origin https://cards.example]

import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { verifyReply } from "../src/assertion.mjs";
import { stateDirFromEnv } from "./register.mjs";
import { readRegistry } from "./create-card.mjs";

export function readLedger(stateDir) {
  const file = path.join(stateDir, "ledger.jsonl");
  const consumed = new Set();
  const entries = [];
  if (!fs.existsSync(file)) return { consumed, entries };
  for (const line of fs.readFileSync(file, "utf8").split("\n")) {
    if (!line.trim()) continue;
    let entry;
    try {
      entry = JSON.parse(line);
    } catch {
      continue;
    }
    entries.push(entry);
    if (entry.type === "consumed" && typeof entry.nonce === "string") {
      consumed.add(entry.nonce);
    }
  }
  return { consumed, entries };
}

export function appendLedger(stateDir, entry) {
  fs.mkdirSync(stateDir, { recursive: true });
  fs.appendFileSync(path.join(stateDir, "ledger.jsonl"), `${JSON.stringify(entry)}\n`, {
    mode: 0o600,
  });
}

export function markerContains(stateDir, cardId) {
  const file = path.join(stateDir, "dummy-executed.txt");
  if (!fs.existsSync(file)) return false;
  return fs
    .readFileSync(file, "utf8")
    .split("\n")
    .some((line) => line.includes(`card_id=${cardId}`));
}

/**
 * Verify a reply and run the dummy action once on a full pass.
 * Returns { ok, reason?, markerPath?, envelopeSha256? }.
 */
export async function verifyAndRun({
  stateDir,
  cardId,
  reply,
  now = Date.now(),
  expectedOrigin = null,
}) {
  const registry = readRegistry(stateDir);
  const cardFile = path.join(stateDir, "cards", `${cardId}.json`);
  if (!fs.existsSync(cardFile)) {
    return { ok: false, reason: "card_not_found" };
  }
  const card = JSON.parse(fs.readFileSync(cardFile, "utf8"));
  const ledger = readLedger(stateDir);

  const result = await verifyReply({
    reply,
    card,
    registry,
    now,
    consumedNonces: ledger.consumed,
    expectedOrigin,
  });

  if (!result.ok) {
    appendLedger(stateDir, {
      type: "refused",
      card_id: cardId,
      reason: result.reason,
      at: new Date(now).toISOString(),
    });
    return { ok: false, reason: result.reason };
  }

  // Defence in depth on top of the nonce ledger: never execute one card twice.
  if (markerContains(stateDir, cardId)) {
    appendLedger(stateDir, {
      type: "refused",
      card_id: cardId,
      reason: "already_executed",
      at: new Date(now).toISOString(),
    });
    return { ok: false, reason: "already_executed" };
  }

  // Consume the nonce BEFORE execution so a reply works once only.
  appendLedger(stateDir, {
    type: "consumed",
    card_id: cardId,
    nonce: card.nonce,
    envelope_sha256: result.envelopeSha256,
    decision: "approve",
    unwrap_path: typeof reply.unwrap_path === "string" ? reply.unwrap_path : "unknown",
    at: new Date(now).toISOString(),
  });

  const markerPath = path.join(stateDir, "dummy-executed.txt");
  fs.appendFileSync(
    markerPath,
    `card_id=${cardId} envelope_sha256=${result.envelopeSha256} action_sha256=${card.action_sha256} unwrap_path=${
      typeof reply.unwrap_path === "string" ? reply.unwrap_path : "unknown"
    } executed_at=${new Date(now).toISOString()}\n`,
    { mode: 0o600 },
  );

  return { ok: true, markerPath, envelopeSha256: result.envelopeSha256 };
}

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--reply") args.reply = argv[++i];
    else if (a === "--card-id") args.cardId = argv[++i];
    else if (a === "--state-dir") args.stateDir = argv[++i];
    else if (a === "--origin") args.origin = argv[++i];
    else if (a === "--help" || a === "-h") args.help = true;
    else args._.push(a);
  }
  return args;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const stateDir = stateDirFromEnv(args.stateDir);
  if (args.help) {
    console.log("usage: node agent/verify-and-run-dummy.mjs --reply <reply.json> | --card-id <uuid> [--state-dir DIR] [--origin ORIGIN]");
    return 0;
  }

  let reply;
  let cardId = args.cardId;
  if (args.reply) {
    reply = JSON.parse(fs.readFileSync(args.reply, "utf8"));
    if (!cardId && reply.binding) cardId = reply.binding.card_id;
  } else if (cardId) {
    const file = path.join(stateDir, "replies", `${cardId}.json`);
    if (!fs.existsSync(file)) {
      console.error(`REFUSED: reply_not_found (${file})`);
      return 1;
    }
    reply = JSON.parse(fs.readFileSync(file, "utf8"));
  } else {
    console.error("REFUSED: --reply <file> or --card-id <uuid> is required");
    return 2;
  }
  if (!cardId) {
    console.error("REFUSED: cannot determine card id from the reply");
    return 1;
  }

  const result = await verifyAndRun({
    stateDir,
    cardId,
    reply,
    expectedOrigin: args.origin || null,
  });
  if (!result.ok) {
    console.log(`REFUSED: ${result.reason}`);
    return 1;
  }
  console.log(
    `EXECUTED card_id=${cardId} envelope_sha256=${result.envelopeSha256} marker=${result.markerPath}`,
  );
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main()
    .then((code) => process.exit(code))
    .catch((err) => {
      console.error(`REFUSED: ${err.message}`);
      process.exit(1);
    });
}
