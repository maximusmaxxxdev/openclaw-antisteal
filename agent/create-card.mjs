#!/usr/bin/env node
// Approval-card creation (agent side).
//
// Reads the registry's PUBLIC material only, encrypts the exact action to the
// approval public key, and writes the envelope to state/cards/<card_id>.json.
// The plaintext action is never persisted. Actions over the cap are refused
// (exit 1), never truncated: a truncated display is the buried-command attack.
//
// Usage:
//   node agent/create-card.mjs --action-file demo/dummy-action.txt [--state-dir DIR]
//   node agent/create-card.mjs --action "exact action text" [--ttl-seconds 300]

import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { b64u, randomBytes, sha256Hex, utf8 } from "../src/canonical.mjs";
import {
  CARD_TTL_MS,
  assertActionAllowed,
  encryptCard,
  envelopeSha256B64u,
} from "../src/envelope.mjs";
import { stateDirFromEnv, REPO_ROOT } from "./register.mjs";

export function readRegistry(stateDir) {
  const file = path.join(stateDir, "registry.json");
  if (!fs.existsSync(file)) {
    throw new Error(`no registry at ${file} (register the phone's card first)`);
  }
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function writeJsonAtomic(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(tmp, file);
}

/**
 * Loop B fix: find an unexpired pending card for one fixed action string.
 * Scans state/cards/*.json for a card whose action_sha256 equals the action's
 * hash, whose expires_at is still in the future, and whose nonce has no
 * consumed entry in the ledger. Returns the card record or null. Expired or
 * consumed cards are ignored so a fresh card is minted as before. The TTL is
 * not lengthened: reuse lasts only until the card's own expiry.
 */
export function findPendingCard({ stateDir, actionText, now = Date.now() }) {
  const actionHash = sha256Hex(utf8(actionText));
  const cardsDir = path.join(stateDir, "cards");
  if (!fs.existsSync(cardsDir)) return null;
  const consumed = new Set();
  const ledgerFile = path.join(stateDir, "ledger.jsonl");
  if (fs.existsSync(ledgerFile)) {
    for (const line of fs.readFileSync(ledgerFile, "utf8").split("\n")) {
      if (!line.trim()) continue;
      try {
        const entry = JSON.parse(line);
        if (entry.type === "consumed" && typeof entry.nonce === "string") {
          consumed.add(entry.nonce);
        }
      } catch {
        // ignore an unreadable ledger line; the ledger parser elsewhere does the same
      }
    }
  }
  let best = null;
  let bestExpires = -Infinity;
  for (const name of fs.readdirSync(cardsDir)) {
    if (!name.endsWith(".json")) continue;
    let card;
    try {
      card = JSON.parse(fs.readFileSync(path.join(cardsDir, name), "utf8"));
    } catch {
      continue;
    }
    if (!card || typeof card !== "object") continue;
    if (card.action_sha256 !== actionHash) continue;
    if (typeof card.nonce !== "string" || consumed.has(card.nonce)) continue;
    const exp = Date.parse(card.expires_at);
    if (!Number.isFinite(exp) || now >= exp) continue;
    if (exp > bestExpires) {
      best = card;
      bestExpires = exp;
    }
  }
  return best;
}

/**
 * Create one approval card. Returns the card record (envelope + public
 * metadata; no plaintext).
 */
export async function createCard({
  stateDir,
  actionText,
  ttlMs = CARD_TTL_MS,
  now = Date.now(),
}) {
  assertActionAllowed(actionText);
  const registry = readRegistry(stateDir);
  if (!registry.approval_public_jwk) throw new Error("registry has no approval public key");

  const issuedAt = new Date(now);
  const { envelope, cardId, nonce, expiresAt } = await encryptCard({
    exactAction: actionText,
    recipientPublicJwk: registry.approval_public_jwk,
    recipientFingerprint: registry.fingerprint,
    issuedAt,
    ttlMs,
  });

  const card = {
    v: 1,
    card_id: cardId,
    challenge: b64u(randomBytes(32)),
    nonce,
    envelope,
    action_sha256: sha256Hex(utf8(actionText)),
    envelope_sha256: envelopeSha256B64u(envelope),
    created_at: issuedAt.toISOString(),
    expires_at: expiresAt,
  };

  writeJsonAtomic(path.join(stateDir, "cards", `${cardId}.json`), card);
  return card;
}

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--action") args.action = argv[++i];
    else if (a === "--action-file") args.actionFile = argv[++i];
    else if (a === "--state-dir") args.stateDir = argv[++i];
    else if (a === "--ttl-seconds") args.ttlSeconds = Number(argv[++i]);
    else if (a === "--help" || a === "-h") args.help = true;
    else args._.push(a);
  }
  return args;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const stateDir = stateDirFromEnv(args.stateDir);
  if (args.help) {
    console.log("usage: node agent/create-card.mjs --action-file <file> | --action <text> [--state-dir DIR] [--ttl-seconds 300]");
    return 0;
  }
  let action;
  if (args.actionFile) {
    const file = path.resolve(args.actionFile);
    action = fs.readFileSync(file, "utf8").replace(/\r?\n$/, "");
  } else if (typeof args.action === "string") {
    action = args.action;
  } else {
    console.error("REFUSED: --action or --action-file is required");
    return 2;
  }
  const ttlMs =
    Number.isFinite(args.ttlSeconds) && args.ttlSeconds !== undefined
      ? args.ttlSeconds * 1000
      : CARD_TTL_MS;

  const card = await createCard({ stateDir, actionText: action, ttlMs });
  console.log(
    JSON.stringify(
      {
        ok: true,
        card_id: card.card_id,
        card_file: path.join(stateDir, "cards", `${card.card_id}.json`),
        expires_at: card.expires_at,
        envelope_sha256: card.envelope_sha256,
        action_chars: action.length,
      },
      null,
      2,
    ),
  );
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main()
    .then((code) => process.exit(code))
    .catch((err) => {
      if (err && err.code === "ACTION_TOO_LONG") {
        console.error(`REFUSED: ${err.message}`);
      } else {
        console.error(`REFUSED: ${err.message}`);
      }
      process.exit(1);
    });
}
