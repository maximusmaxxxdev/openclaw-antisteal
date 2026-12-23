#!/usr/bin/env node
// Gate G8: the gated dummy tool (OpenClaw skill-wrapper path).
//
// One fixed dummy action, no arbitrary command/action parameter. The tool
// creates ONE approval card, prints BLOCKED, and then waits for a signed reply
// to appear at state/replies/<card_id>.json. Nothing executes until
// verifyAndRun() (the sole execution path) returns ok; forged, tampered,
// expired or replayed replies leave the dummy unrun.
//
// This gates the skill-wrapper path only. It is not an OS sandbox over the
// agent: an agent that bypasses this script can still run anything it can run.
//
// Usage:
//   node agent/gated-dummy-tool.mjs [--state-dir DIR] [--timeout-seconds 300]
//        [--poll-ms 250] [--origin https://cards.example]

import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { stateDirFromEnv, REPO_ROOT } from "./register.mjs";
import { createCard, findPendingCard } from "./create-card.mjs";
import { verifyAndRun } from "./verify-and-run-dummy.mjs";

export const DEFAULT_TIMEOUT_MS = 300_000;
export const DEFAULT_POLL_MS = 250;

// The one fixed dummy action: exactly what tests/dummy-e2e.test.mjs reads.
export function dummyAction() {
  return fs
    .readFileSync(path.join(REPO_ROOT, "demo", "dummy-action.txt"), "utf8")
    .replace(/\r?\n$/, "");
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function readReplyFile(file) {
  if (!fs.existsSync(file)) return { status: "none" };
  try {
    return { status: "parsed", reply: JSON.parse(fs.readFileSync(file, "utf8")) };
  } catch {
    return { status: "unparseable" };
  }
}

/**
 * Create one dummy card, block until a reply arrives, and verify-and-run it.
 * Returns { ok, cardId, expiresAt, reason?, markerPath?, envelopeSha256? }.
 */
export async function gatedDummyTool({
  stateDir,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  pollMs = DEFAULT_POLL_MS,
  expectedOrigin = null,
  log = (line) => process.stdout.write(`${line}\n`),
}) {
  // One pending card per fixed action: resume an unexpired pending card for
  // the same action and unconsumed nonce instead of minting a second card.
  const actionText = dummyAction();
  const pending = findPendingCard({ stateDir, actionText });
  const card = pending || (await createCard({ stateDir, actionText }));
  log(`BLOCKED card_id=${card.card_id} expires_at=${card.expires_at}`);

  const replyFile = path.join(stateDir, "replies", `${card.card_id}.json`);
  const deadline = Date.now() + timeoutMs;
  let sawUnparseable = false;

  const attempt = async () => {
    const found = readReplyFile(replyFile);
    if (found.status === "none") return null;
    if (found.status === "unparseable") {
      sawUnparseable = true; // partially written file: keep polling
      return null;
    }
    const result = await verifyAndRun({
      stateDir,
      cardId: card.card_id,
      reply: found.reply,
      expectedOrigin,
    });
    if (!result.ok) {
      log(`REFUSED: ${result.reason}`);
      return { ok: false, cardId: card.card_id, expiresAt: card.expires_at, reason: result.reason };
    }
    log(
      `EXECUTED card_id=${card.card_id} envelope_sha256=${result.envelopeSha256} marker=${result.markerPath}`,
    );
    return {
      ok: true,
      cardId: card.card_id,
      expiresAt: card.expires_at,
      markerPath: result.markerPath,
      envelopeSha256: result.envelopeSha256,
    };
  };

  while (Date.now() < deadline) {
    const result = await attempt();
    if (result) return result;
    await sleep(Math.min(pollMs, Math.max(0, deadline - Date.now())));
  }

  // Final look at the deadline boundary before failing closed.
  const last = await attempt();
  if (last) return last;

  const reason = sawUnparseable ? "unparseable_reply" : "timeout_awaiting_approve";
  log(`REFUSED: ${reason}`);
  return { ok: false, cardId: card.card_id, expiresAt: card.expires_at, reason };
}

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--state-dir") args.stateDir = argv[++i];
    else if (a === "--timeout-seconds") args.timeoutSeconds = Number(argv[++i]);
    else if (a === "--poll-ms") args.pollMs = Number(argv[++i]);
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
    console.log(
      "usage: node agent/gated-dummy-tool.mjs [--state-dir DIR] [--timeout-seconds 300] [--poll-ms 250] [--origin ORIGIN]",
    );
    return 0;
  }
  if (args._.length > 0) {
    console.error(`REFUSED: unknown arguments: ${args._.join(" ")} (this tool has no action parameter)`);
    return 2;
  }
  const timeoutMs =
    args.timeoutSeconds === undefined ? DEFAULT_TIMEOUT_MS : args.timeoutSeconds * 1000;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    console.error("REFUSED: --timeout-seconds must be a positive number");
    return 2;
  }
  const pollMs = args.pollMs === undefined ? DEFAULT_POLL_MS : args.pollMs;
  if (!Number.isFinite(pollMs) || pollMs <= 0) {
    console.error("REFUSED: --poll-ms must be a positive number");
    return 2;
  }

  const result = await gatedDummyTool({
    stateDir,
    timeoutMs,
    pollMs,
    expectedOrigin: args.origin || null,
  });
  return result.ok ? 0 : 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main()
    .then((code) => process.exit(code))
    .catch((err) => {
      console.error(`REFUSED: ${err.message}`);
      process.exit(1);
    });
}
