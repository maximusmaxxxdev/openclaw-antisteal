#!/usr/bin/env node
// Zero-dependency store-and-forward server for the dummy demo.
//
// Binds 127.0.0.1 only. It stores and serves public keys, wrapped ciphertext
// blobs, card envelopes and signed replies — never plaintext, never a private
// key, never a passphrase. TLS is terminated in front of it (documented in
// README); the phone page must be a direct top-level HTTPS page.
//
// Routes:
//   GET  /                 phone/index.html (CSP: connect-src 'self')
//   GET  /manifest.webmanifest, /sw.js, /icon-*.png, /apple-touch-icon.png  PWA assets
//   GET  /push/public-key  VAPID public key only (private key never served)
//   POST /push/subscriptions  store one device push subscription (endpoint + public push keys)
//   DELETE /push/subscriptions  drop one subscription by endpoint
//   GET  /website-login/public-key  server website-login public key only
//                          (gate G11; private key never served)
//   GET  /registry         registration record (public + wrapped material)
//   POST /cards            store one card envelope by id; then best-effort
//                          dummy push to stored subscriptions carrying
//                          ONLY {card_id, url} — never card content
//   GET  /cards/:id        fetch one card envelope
//   POST /replies          store one signed reply by card id
//   GET  /replies/:id      fetch one signed reply
//   GET  /health           liveness
//
// Usage: node server/server.mjs [--port 8787] [--state-dir DIR]

import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { isUuidV4 } from "../src/canonical.mjs";
import { envelopeSha256B64u } from "../src/envelope.mjs";
import { scanForSecrets, stateDirFromEnv } from "../agent/register.mjs";
import { makePngIcon } from "../src/png-icon.mjs";
import {
  DUMMY_SITE,
  DUMMY_USERNAME,
  WEBSITE_LOGIN_ALG,
  WEBSITE_LOGIN_KIND,
  loadOrCreateWebsiteLoginKeys,
} from "../src/website-login.mjs";
import {
  buildPushPayload,
  loadOrCreateVapidKeys,
  loadSubscriptions,
  removeSubscription,
  saveSubscriptions,
  sendPushToSubscriptions,
  upsertSubscription,
  validateSubscription,
} from "../src/push.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(HERE, "..");
export const MAX_BODY_BYTES = 64 * 1024;
export const PURGE_GRACE_MS = 60 * 60 * 1000;

const CSP =
  "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; " +
  "connect-src 'self'; img-src 'self'; manifest-src 'self'; worker-src 'self'; " +
  "base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

function readJson(file) {
  if (!fs.existsSync(file)) return null;
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function writeJsonAtomic(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(tmp, file);
}

function sendJson(res, status, value) {
  const body = JSON.stringify(value);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
  });
  res.end(body);
}

function sendText(res, status, text, extraHeaders = {}) {
  res.writeHead(status, {
    "content-type": "text/plain; charset=utf-8",
    "cache-control": "no-store",
    ...extraHeaders,
  });
  res.end(text);
}

function sendBytes(res, status, bytes, contentType, extraHeaders = {}) {
  res.writeHead(status, {
    "content-type": contentType,
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    ...extraHeaders,
  });
  return res.end(bytes);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let done = false;
    req.on("data", (chunk) => {
      if (done) return;
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        done = true;
        req.removeAllListeners("data");
        req.resume(); // drain without storing; do not destroy before the 413 is sent
        reject(Object.assign(new Error("body too large"), { status: 413 }));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!done) resolve(Buffer.concat(chunks).toString("utf8"));
    });
    req.on("error", reject);
  });
}

function validateCardShape(card) {
  if (!card || typeof card !== "object" || card.v !== 1) throw new Error("card v must be 1");
  if (!isUuidV4(card.card_id)) throw new Error("card_id must be a UUID v4");
  if (!card.envelope || typeof card.envelope !== "object") throw new Error("envelope missing");
  for (const f of ["challenge", "nonce", "expires_at", "action_sha256"]) {
    if (typeof card[f] !== "string" || card[f].length === 0) throw new Error(`card ${f} missing`);
  }
  const computed = envelopeSha256B64u(card.envelope);
  if (card.envelope_sha256 && card.envelope_sha256 !== computed) {
    throw new Error("card envelope_sha256 does not match the envelope");
  }
  if (card.expires_at !== card.envelope.header.expires_at) {
    throw new Error("card expires_at does not match the envelope header");
  }
}

function validateReplyShape(cardId, reply) {
  if (!reply || typeof reply !== "object" || reply.v !== 1) throw new Error("reply v must be 1");
  if (!reply.binding || reply.binding.card_id !== cardId) {
    throw new Error("reply binding.card_id does not match card_id");
  }
  for (const f of ["credential_id", "client_data_json", "authenticator_data", "signature"]) {
    if (typeof reply[f] !== "string") throw new Error(`reply ${f} missing`);
  }
}

/** Delete cards more than PURGE_GRACE_MS past expiry. */
export function purgeExpired(stateDir, now = Date.now()) {
  const dir = path.join(stateDir, "cards");
  if (!fs.existsSync(dir)) return 0;
  let removed = 0;
  for (const name of fs.readdirSync(dir)) {
    if (!name.endsWith(".json")) continue;
    const file = path.join(dir, name);
    try {
      const card = JSON.parse(fs.readFileSync(file, "utf8"));
      const exp = Date.parse(card.expires_at);
      if (Number.isFinite(exp) && now > exp + PURGE_GRACE_MS) {
        fs.unlinkSync(file);
        removed += 1;
      }
    } catch {
      // leave unreadable files alone; they are never served without validation
    }
  }
  return removed;
}

export function createServer({
  stateDir = stateDirFromEnv(),
  rootDir = REPO_ROOT,
  pushSender = null,
  fetchImpl = fetch,
  vapid = null,
} = {}) {
  let cachedVapid = vapid && vapid.publicKey && vapid.privateKey ? vapid : null;
  const getVapid = () => {
    if (!cachedVapid) cachedVapid = loadOrCreateVapidKeys(stateDir);
    return cachedVapid;
  };

  let cachedWebsiteKeys = null;
  const getWebsiteKeys = async () => {
    if (!cachedWebsiteKeys) cachedWebsiteKeys = await loadOrCreateWebsiteLoginKeys(stateDir);
    return cachedWebsiteKeys;
  };

  // Best-effort dummy push for a newly stored card. Carries only
  // {card_id, url}. A push failure never fails card creation: the card
  // is already stored and the phone can load it by id as before.
  async function notifyNewCard(cardId) {
    const subscriptions = loadSubscriptions(stateDir);
    if (subscriptions.length === 0) return;
    const payload = buildPushPayload(cardId);
    const { remaining } = await sendPushToSubscriptions({
      subscriptions,
      payload,
      vapid: getVapid(),
      fetchImpl,
      pushSender,
    });
    if (remaining.length !== subscriptions.length) {
      saveSubscriptions(stateDir, remaining);
    }
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, "http://127.0.0.1");
      const pathname = url.pathname;

      if (req.method === "GET" && pathname === "/health") {
        return sendJson(res, 200, { ok: true });
      }

      if (req.method === "GET" && (pathname === "/" || pathname === "/index.html")) {
        const file = path.join(rootDir, "phone", "index.html");
        if (!fs.existsSync(file)) return sendText(res, 404, "phone page not built");
        const html = fs.readFileSync(file, "utf8");
        res.writeHead(200, {
          "content-type": "text/html; charset=utf-8",
          "cache-control": "no-store",
          "content-security-policy": CSP,
          "x-content-type-options": "nosniff",
          "referrer-policy": "no-referrer",
        });
        return res.end(html);
      }

      if (req.method === "GET" && pathname === "/manifest.webmanifest") {
        const file = path.join(rootDir, "phone", "manifest.webmanifest");
        if (!fs.existsSync(file)) return sendText(res, 404, "manifest not built");
        return sendBytes(res, 200, fs.readFileSync(file), "application/manifest+json; charset=utf-8");
      }

      if (req.method === "GET" && pathname === "/sw.js") {
        const file = path.join(rootDir, "phone", "sw.js");
        if (!fs.existsSync(file)) return sendText(res, 404, "service worker not built");
        return sendBytes(res, 200, fs.readFileSync(file), "text/javascript; charset=utf-8", {
          "service-worker-allowed": "/",
        });
      }

      const iconSizes = {
        "/icon-192.png": 192,
        "/icon-512.png": 512,
        "/apple-touch-icon.png": 180,
      };
      if (req.method === "GET" && iconSizes[pathname]) {
        return sendBytes(res, 200, makePngIcon(iconSizes[pathname]), "image/png");
      }

      if (req.method === "GET" && pathname === "/push/public-key") {
        // Public key only. The VAPID private key is never served.
        return sendJson(res, 200, { publicKey: getVapid().publicKey });
      }

      if (req.method === "GET" && pathname === "/website-login/public-key") {
        // Server website-login PUBLIC key only (gate G11). The phone uses it
        // to encrypt Mike's chosen dummy website password at registration;
        // the private key is never served and never leaves this machine.
        const keys = await getWebsiteKeys();
        return sendJson(res, 200, {
          public_jwk: keys.public_jwk,
          fingerprint: keys.fingerprint,
          alg: WEBSITE_LOGIN_ALG,
          kind: WEBSITE_LOGIN_KIND,
          site: DUMMY_SITE,
          username: DUMMY_USERNAME,
        });
      }

      if (req.method === "POST" && pathname === "/push/subscriptions") {
        const body = await readBody(req);
        const subscription = validateSubscription(JSON.parse(body));
        const next = upsertSubscription(loadSubscriptions(stateDir), subscription);
        saveSubscriptions(stateDir, next);
        return sendJson(res, 200, { ok: true });
      }

      if (req.method === "DELETE" && pathname === "/push/subscriptions") {
        const body = await readBody(req);
        const { endpoint } = JSON.parse(body);
        if (typeof endpoint !== "string" || endpoint.length === 0) {
          return sendJson(res, 400, { error: "bad_endpoint" });
        }
        saveSubscriptions(stateDir, removeSubscription(loadSubscriptions(stateDir), endpoint));
        return sendJson(res, 200, { ok: true });
      }

      if (req.method === "GET" && pathname === "/registry") {
        const record = readJson(path.join(stateDir, "registry.json"));
        if (!record) return sendJson(res, 404, { error: "registry_empty" });
        try {
          scanForSecrets(record);
        } catch (err) {
          return sendJson(res, 500, { error: "registry_rejected", reason: err.message });
        }
        return sendJson(res, 200, record);
      }

      if (req.method === "POST" && pathname === "/registration-card") {
        const body = await readBody(req);
        const card = JSON.parse(body);
        scanForSecrets(card);
        writeJsonAtomic(path.join(stateDir, "registration-card.json"), card);
        return sendJson(res, 200, { ok: true, fingerprint: card.fingerprint || null });
      }

      if (req.method === "POST" && pathname === "/cards") {
        const body = await readBody(req);
        const card = JSON.parse(body);
        validateCardShape(card);
        // Loop C fix: one card id is stored and pushed at most once. A repeat
        // POST of the same envelope returns deduped without a rewrite or push;
        // a different envelope under an existing id is a conflict, never an
        // overwrite. An unreadable stored card fails validation and is left
        // alone (the read-back error is returned, never overwritten).
        const cardFile = path.join(stateDir, "cards", `${card.card_id}.json`);
        const existing = readJson(cardFile);
        if (existing) {
          validateCardShape(existing);
          const existingHash =
            existing.envelope_sha256 || envelopeSha256B64u(existing.envelope);
          if (existingHash === card.envelope_sha256) {
            return sendJson(res, 200, { ok: true, card_id: card.card_id, deduped: true });
          }
          return sendJson(res, 409, { error: "card_id_conflict" });
        }
        writeJsonAtomic(cardFile, card);
        try {
          await notifyNewCard(card.card_id);
        } catch {
          // dummy push is best-effort; the stored card above is the record
        }
        return sendJson(res, 200, { ok: true, card_id: card.card_id });
      }

      const cardMatch = pathname.match(/^\/cards\/([^/]+)$/);
      if (cardMatch && req.method === "GET") {
        const id = cardMatch[1];
        if (!isUuidV4(id)) return sendJson(res, 400, { error: "bad_card_id" });
        const card = readJson(path.join(stateDir, "cards", `${id}.json`));
        if (!card) return sendJson(res, 404, { error: "card_not_found" });
        const exp = Date.parse(card.expires_at);
        if (Number.isFinite(exp) && Date.now() >= exp) {
          return sendJson(res, 410, { error: "card_expired" });
        }
        return sendJson(res, 200, card);
      }

      if (req.method === "POST" && pathname === "/replies") {
        const body = await readBody(req);
        const { card_id: cardId, reply } = JSON.parse(body);
        if (!isUuidV4(cardId)) return sendJson(res, 400, { error: "bad_card_id" });
        validateReplyShape(cardId, reply);
        writeJsonAtomic(path.join(stateDir, "replies", `${cardId}.json`), reply);
        return sendJson(res, 200, { ok: true, card_id: cardId });
      }

      const replyMatch = pathname.match(/^\/replies\/([^/]+)$/);
      if (replyMatch && req.method === "GET") {
        const id = replyMatch[1];
        if (!isUuidV4(id)) return sendJson(res, 400, { error: "bad_card_id" });
        const reply = readJson(path.join(stateDir, "replies", `${id}.json`));
        if (!reply) return sendJson(res, 404, { error: "reply_not_found" });
        return sendJson(res, 200, reply);
      }

      if (
        pathname === "/" ||
        pathname.startsWith("/cards") ||
        pathname.startsWith("/replies") ||
        pathname.startsWith("/push/") ||
        pathname.startsWith("/website-login/") ||
        pathname === "/registry" ||
        pathname === "/manifest.webmanifest" ||
        pathname === "/sw.js" ||
        pathname === "/icon-192.png" ||
        pathname === "/icon-512.png" ||
        pathname === "/apple-touch-icon.png"
      ) {
        return sendJson(res, 405, { error: "method_not_allowed" });
      }
      return sendJson(res, 404, { error: "not_found" });
    } catch (err) {
      const status = err.status || 400;
      return sendJson(res, status, { error: "bad_request", reason: err.message });
    }
  });

  const timer = setInterval(() => purgeExpired(stateDir), 60 * 1000);
  timer.unref();
  server.on("close", () => clearInterval(timer));
  return server;
}

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--port") args.port = Number(argv[++i]);
    else if (argv[i] === "--state-dir") args.stateDir = argv[++i];
  }
  return args;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = parseArgs(process.argv.slice(2));
  const port = args.port || Number(process.env.EAC_PORT || 8787);
  const stateDir = stateDirFromEnv(args.stateDir);
  const server = createServer({ stateDir });
  server.listen(port, "127.0.0.1", () => {
    console.log(`encrypted-approval-cards server on http://127.0.0.1:${port} (state: ${stateDir})`);
    console.log("TLS terminates in front of this server; the phone must use a direct HTTPS top-level page.");
  });
}
