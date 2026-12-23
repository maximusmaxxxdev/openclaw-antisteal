#!/usr/bin/env node
// Gate G11: gated dummy httpbin login (dummy credentials only).
//
// Flow: create ONE approval card whose exact action asks Mike to approve a
// dummy login to httpbin basic-auth as user "dummy" using the saved dummy
// website password (the action never contains the password). Optionally POST
// the card to the loopback server, which pushes ONLY {card_id, url} to the
// phone. Block until a signed reply arrives. Verify the full chain
// (signature, challenge, envelope hash, card id/nonce, expiry, nonce ledger,
// decision) via src/assertion.mjs; consume the nonce BEFORE decrypting;
// only then decrypt the registry website_login blob in memory, run ONE
// httpbin basic-auth login, and write state/httpbin-login-executed.txt
// (card id + envelope hash + authenticated flag — never the password, the
// request URL, or the Authorization header).
//
// Hard stops (fail closed, no login attempted):
//   website_login_not_registered  registry has no website_login blob
//   <verifyReply reason>          forged/expired/replayed/tampered/refused
//   website_login_decrypt_failed  blob does not decrypt under the server key
//   httpbin_login_refused         httpbin did not return authenticated:true
//   timeout_awaiting_approve / unparseable_reply
//
// Claim limit: the server website-login private key holder could decrypt
// outside this gate (see src/website-login.mjs). This proves this code path
// never decrypts or logs in before a verified approval, mirroring G8.
//
// Usage:
//   node agent/gated-httpbin-login.mjs [--state-dir DIR]
//        [--timeout-seconds 300] [--poll-ms 250]
//        [--origin https://cards.example] [--server-url http://127.0.0.1:8787]
//        [--httpbin-base-url https://httpbin.org]

import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { verifyReply } from "../src/assertion.mjs";
import {
  decryptWebsitePassword,
  loadOrCreateWebsiteLoginKeys,
  performDummyHttpbinLogin,
} from "../src/website-login.mjs";
import { stateDirFromEnv } from "./register.mjs";
import { createCard, readRegistry } from "./create-card.mjs";
import { appendLedger, readLedger } from "./verify-and-run-dummy.mjs";

export const DEFAULT_TIMEOUT_MS = 300_000;
export const DEFAULT_POLL_MS = 250;
export const LOGIN_ACTION =
  "Approve dummy login to the dummy httpbin basic-auth site as user dummy, " +
  "using the saved dummy website password. Dummy login only.";
export const LOGIN_MARKER_FILE = "httpbin-login-executed.txt";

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

function loginMarkerContains(stateDir, cardId) {
  const file = path.join(stateDir, LOGIN_MARKER_FILE);
  if (!fs.existsSync(file)) return false;
  return fs.readFileSync(file, "utf8").split("\n").some((line) => line.includes(`card_id=${cardId}`));
}

function refused(stateDir, cardId, reason, at, log) {
  appendLedger(stateDir, { type: "refused", card_id: cardId, reason, at: new Date(at).toISOString() });
  log(`REFUSED: ${reason}`);
  return { ok: false, cardId, reason };
}

/**
 * Create one login card, block until a signed reply arrives, verify it,
 * consume the nonce, then (only then) decrypt and run the dummy login once.
 * Returns {ok, cardId, reason?, markerPath?, envelopeSha256?, status?}.
 */
export async function gatedHttpbinLogin({
  stateDir,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  pollMs = DEFAULT_POLL_MS,
  expectedOrigin = null,
  serverUrl = null,
  httpbinBaseUrl = "https://httpbin.org",
  fetchImpl = fetch,
  now = Date.now,
  log = (line) => process.stdout.write(`${line}\n`),
}) {
  const registry = readRegistry(stateDir);
  if (!registry.website_login) {
    log("REFUSED: website_login_not_registered");
    return { ok: false, reason: "website_login_not_registered" };
  }

  const card = await createCard({ stateDir, actionText: LOGIN_ACTION });
  if (serverUrl) {
    let res;
    try {
      res = await fetchImpl(`${serverUrl.replace(/\/$/, "")}/cards`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(card),
        signal: AbortSignal.timeout(10000),
      });
    } catch {
      log("REFUSED: card_store_failed");
      return { ok: false, cardId: card.card_id, reason: "card_store_failed" };
    }
    if (!res || res.status < 200 || res.status >= 300) {
      log("REFUSED: card_store_failed");
      return { ok: false, cardId: card.card_id, reason: "card_store_failed" };
    }
  }
  log(`BLOCKED card_id=${card.card_id} expires_at=${card.expires_at}`);

  const replyFile = path.join(stateDir, "replies", `${card.card_id}.json`);
  const deadline = now() + timeoutMs;
  let sawUnparseable = false;

  const attempt = async () => {
    const found = readReplyFile(replyFile);
    if (found.status === "none") return null;
    if (found.status === "unparseable") {
      sawUnparseable = true;
      return null;
    }
    const at = now();

    // --- verify BEFORE any decryption or login ---
    const ledger = readLedger(stateDir);
    const result = await verifyReply({
      reply: found.reply,
      card,
      registry,
      now: at,
      consumedNonces: ledger.consumed,
      expectedOrigin,
    });
    if (!result.ok) {
      return refused(stateDir, card.card_id, result.reason, at, log);
    }
    if (loginMarkerContains(stateDir, card.card_id)) {
      return refused(stateDir, card.card_id, "already_executed", at, log);
    }

    // Consume the nonce BEFORE decrypting or logging in: one login only.
    appendLedger(stateDir, {
      type: "consumed",
      card_id: card.card_id,
      nonce: card.nonce,
      envelope_sha256: result.envelopeSha256,
      decision: "approve",
      unwrap_path: typeof found.reply.unwrap_path === "string" ? found.reply.unwrap_path : "unknown",
      action: "dummy-httpbin-login",
      at: new Date(at).toISOString(),
    });

    let password = null;
    try {
      const keys = await loadOrCreateWebsiteLoginKeys(stateDir);
      try {
        password = await decryptWebsitePassword(registry.website_login, keys.private_jwk);
      } catch {
        return refused(stateDir, card.card_id, "website_login_decrypt_failed", at, log);
      }
      let login;
      try {
        login = await performDummyHttpbinLogin({
          password,
          fetchImpl,
          baseUrl: httpbinBaseUrl,
        });
      } catch {
        return refused(stateDir, card.card_id, "httpbin_login_failed", at, log);
      }
      if (!login.ok) {
        const out = refused(stateDir, card.card_id, "httpbin_login_refused", at, log);
        out.status = login.status;
        return out;
      }
      const markerPath = path.join(stateDir, LOGIN_MARKER_FILE);
      fs.appendFileSync(
        markerPath,
        `card_id=${card.card_id} envelope_sha256=${result.envelopeSha256} ` +
          `authenticated=true user=dummy httpbin_status=${login.status} executed_at=${new Date(now()).toISOString()}\n`,
        { mode: 0o600 },
      );
      log(
        `EXECUTED card_id=${card.card_id} envelope_sha256=${result.envelopeSha256} httpbin_authenticated=true marker=${markerPath}`,
      );
      return {
        ok: true,
        cardId: card.card_id,
        markerPath,
        envelopeSha256: result.envelopeSha256,
        status: login.status,
      };
    } finally {
      password = null; // drop the only in-memory copy after the single use
    }
  };

  while (now() < deadline) {
    const result = await attempt();
    if (result) return result;
    await sleep(Math.min(pollMs, Math.max(0, deadline - now())));
  }
  const last = await attempt();
  if (last) return last;
  const reason = sawUnparseable ? "unparseable_reply" : "timeout_awaiting_approve";
  log(`REFUSED: ${reason}`);
  return { ok: false, cardId: card.card_id, reason };
}

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--state-dir") args.stateDir = argv[++i];
    else if (a === "--timeout-seconds") args.timeoutSeconds = Number(argv[++i]);
    else if (a === "--poll-ms") args.pollMs = Number(argv[++i]);
    else if (a === "--origin") args.origin = argv[++i];
    else if (a === "--server-url") args.serverUrl = argv[++i];
    else if (a === "--httpbin-base-url") args.httpbinBaseUrl = argv[++i];
    else if (a === "--help" || a === "-h") args.help = true;
    else args._.push(a);
  }
  return args;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    console.log(
      "usage: node agent/gated-httpbin-login.mjs [--state-dir DIR] [--timeout-seconds 300] [--poll-ms 250] [--origin ORIGIN] [--server-url URL] [--httpbin-base-url URL]",
    );
    return 0;
  }
  if (args._.length > 0) {
    console.error(`REFUSED: unknown arguments: ${args._.join(" ")} (this tool takes no password or action parameter)`);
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
  const result = await gatedHttpbinLogin({
    stateDir: stateDirFromEnv(args.stateDir),
    timeoutMs,
    pollMs,
    expectedOrigin: args.origin || null,
    serverUrl: args.serverUrl || process.env.EAC_SERVER_URL || null,
    httpbinBaseUrl: args.httpbinBaseUrl || "https://httpbin.org",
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
