// Safari web-push (dummy) gates: PWA manifest + service worker assets,
// VAPID public-key / subscription endpoints on the loopback server, and
// a push on new card creation carrying ONLY {card_id, url}.
// Real delivery to a phone is NOT claimed here: it needs the
// home-screen app + granted permission on the device (unmeasured).
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

import { b64u, randomBytes } from "../src/canonical.mjs";
import {
  PBKDF2_ITERATIONS,
  generateApprovalKeypair,
  keyFingerprint,
  wrapApprovalKeyWithPassphrase,
  wrapApprovalKeyWithPrf,
} from "../src/unwrap.mjs";
import { createSimulatedPasskey } from "../src/assertion.mjs";
import { registerCard } from "../agent/register.mjs";
import { createCard } from "../agent/create-card.mjs";
import { createServer } from "../server/server.mjs";
import {
  buildPushPayload,
  generateVapidKeys,
  loadOrCreateVapidKeys,
  loadSubscriptions,
  sendPush,
  signVapidJwt,
  validateSubscription,
} from "../src/push.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..");
const ACTION = fs
  .readFileSync(path.join(REPO, "demo", "dummy-action.txt"), "utf8")
  .replace(/\r?\n$/, "");
const DUMMY_TOKEN = "WORKSHOP-WONDERS-DUMMY-ACTION";
const CARD_ID = "11111111-1111-4111-8111-111111111111";

/** A Safari-shaped dummy subscription: real P-256 point + 16-byte auth. */
function makeSubscription(endpoint = "https://push.example.test/sub/1") {
  const { publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const jwk = publicKey.export({ format: "jwk" });
  const point = Buffer.concat([
    Buffer.from([0x04]),
    Buffer.from(jwk.x, "base64url"),
    Buffer.from(jwk.y, "base64url"),
  ]);
  return {
    endpoint,
    expirationTime: null,
    keys: {
      p256dh: b64u(point),
      auth: b64u(crypto.randomBytes(16)),
    },
  };
}

function hkdfExtract(salt, ikm) {
  return crypto.createHmac("sha256", Buffer.from(salt)).update(Buffer.from(ikm)).digest();
}
function hkdfExpand(prk, info, length) {
  const parts = [];
  let t = Buffer.alloc(0);
  let done = 0;
  for (let counter = 1; done < length; counter += 1) {
    t = crypto.createHmac("sha256", Buffer.from(prk))
      .update(Buffer.concat([t, Buffer.from(info), Buffer.from([counter])]))
      .digest();
    parts.push(t);
    done += t.length;
  }
  return Buffer.concat(parts).subarray(0, length);
}

/** Independent RFC 8291 aes128gcm decryption for a known receiver. */
function decryptPushBody(body, receiverPrivateKey, authBytes) {
  const salt = body.subarray(0, 16);
  const rs = body.readUInt32BE(16);
  const idlen = body[20];
  const asPublic = body.subarray(21, 21 + idlen);
  const ciphertext = body.subarray(21 + idlen);
  assert.equal(rs, 4096);
  assert.equal(idlen, 65);
  const asKey = crypto.createPublicKey({
    key: { kty: "EC", crv: "P-256", x: b64u(asPublic.subarray(1, 33)), y: b64u(asPublic.subarray(33, 65)) },
    format: "jwk",
  });
  const shared = crypto.diffieHellman({ privateKey: receiverPrivateKey, publicKey: asKey });
  // receiver public point for the context, derived from the private key
  const ecdh = crypto.createECDH("prime256v1");
  ecdh.setPrivateKey(Buffer.from(receiverPrivateKey.export({ format: "jwk" }).d, "base64url"));
  const uaPublic = ecdh.getPublicKey();
  const prkKey = hkdfExtract(authBytes, shared);
  const context = Buffer.concat([
    Buffer.from("WebPush: info", "utf8"),
    Buffer.from([0x00]),
    uaPublic,
    asPublic,
  ]);
  const ikm = hkdfExpand(prkKey, context, 32);
  const prk = hkdfExtract(salt, ikm);
  const cek = hkdfExpand(prk, Buffer.concat([Buffer.from("Content-Encoding: aes128gcm", "utf8"), Buffer.from([0x00])]), 16);
  const nonce = hkdfExpand(prk, Buffer.concat([Buffer.from("Content-Encoding: nonce", "utf8"), Buffer.from([0x00])]), 12);
  const decipher = crypto.createDecipheriv("aes-128-gcm", cek, nonce);
  decipher.setAuthTag(ciphertext.subarray(ciphertext.length - 16));
  const plain = Buffer.concat([
    decipher.update(ciphertext.subarray(0, ciphertext.length - 16)),
    decipher.final(),
  ]);
  assert.equal(plain[plain.length - 1], 0x02, "final-record padding delimiter");
  return plain.subarray(0, plain.length - 1).toString("utf8");
}

test("push payload carries only card_id + its link", () => {
  const payload = buildPushPayload(CARD_ID);
  assert.deepEqual(Object.keys(payload).sort(), ["card_id", "url"]);
  assert.equal(payload.card_id, CARD_ID);
  assert.equal(payload.url, `/?card_id=${CARD_ID}`);
  assert.equal(JSON.stringify(payload).includes(DUMMY_TOKEN), false);
  assert.throws(() => buildPushPayload("not-a-uuid"), /UUID/);
  assert.throws(() => buildPushPayload("../../etc/passwd"), /UUID/);
});

test("validateSubscription accepts a Safari-shaped dummy sub and strips extras", () => {
  const raw = { ...makeSubscription(), junk: "drop me", keys: { ...makeSubscription().keys, extra: 1 } };
  const clean = validateSubscription(raw);
  assert.deepEqual(Object.keys(clean).sort(), ["endpoint", "expirationTime", "keys"]);
  assert.deepEqual(Object.keys(clean.keys).sort(), ["auth", "p256dh"]);
  assert.equal(clean.expirationTime, null);

  const bad = (mutate) => {
    const sub = makeSubscription();
    mutate(sub);
    assert.throws(() => validateSubscription(sub));
  };
  bad((s) => { s.endpoint = "http://push.example.test/x"; });
  bad((s) => { s.endpoint = "not a url"; });
  bad((s) => { s.keys.p256dh = b64u(crypto.randomBytes(32)); });
  bad((s) => { s.keys.p256dh = b64u(Buffer.concat([Buffer.from([0x05]), crypto.randomBytes(64)])); });
  bad((s) => { s.keys.auth = b64u(crypto.randomBytes(8)); });
  bad((s) => { delete s.keys; });
  bad((s) => { s.expirationTime = "soon"; });
});

test("VAPID keys: generate, persist, reload; mismatch rejected", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "eac-vapid-"));
  const first = loadOrCreateVapidKeys(dir);
  assert.equal(Buffer.from(first.publicKey, "base64url").length, 65);
  assert.equal(Buffer.from(first.privateKey, "base64url").length, 32);
  const second = loadOrCreateVapidKeys(dir);
  assert.deepEqual(second, first);
  const generated = generateVapidKeys();
  assert.equal(Buffer.from(generated.publicKey, "base64url")[0], 0x04);
  // env pair whose keys do not match must be refused, not served
  assert.throws(() =>
    loadOrCreateVapidKeys(dir, {
      env: { EAC_VAPID_PUBLIC_KEY: generated.publicKey, EAC_VAPID_PRIVATE_KEY: first.privateKey },
    })
  );
});

test("sendPush: aes128gcm body decrypts to the payload; VAPID JWT verifies", async () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const jwk = publicKey.export({ format: "jwk" });
  const point = Buffer.concat([
    Buffer.from([0x04]),
    Buffer.from(jwk.x, "base64url"),
    Buffer.from(jwk.y, "base64url"),
  ]);
  const authBytes = crypto.randomBytes(16);
  const subscription = {
    endpoint: "https://webkitpush.cloud.apple.com/dummy-subscription",
    expirationTime: null,
    keys: { p256dh: b64u(point), auth: b64u(authBytes) },
  };
  const vapid = generateVapidKeys();
  const payload = buildPushPayload(CARD_ID);

  let captured;
  const fakeFetch = async (url, opts) => {
    captured = { url, opts };
    return { status: 201 };
  };
  const res = await sendPush({ subscription, payload, vapid, fetchImpl: fakeFetch });
  assert.deepEqual(res, { ok: true, status: 201, gone: false });
  assert.equal(captured.url, subscription.endpoint);
  assert.equal(captured.opts.method, "POST");
  assert.equal(captured.opts.headers["content-encoding"], "aes128gcm");
  assert.equal(captured.opts.headers.ttl, "300");

  const plain = decryptPushBody(Buffer.from(captured.opts.body), privateKey, authBytes);
  assert.deepEqual(JSON.parse(plain), payload);

  const authz = captured.opts.headers.authorization;
  assert.ok(authz.startsWith("vapid t="), authz);
  assert.ok(authz.includes(`, k=${vapid.publicKey}`), authz);
  assert.equal(authz.includes(vapid.privateKey), false);

  const jwt = authz.match(/t=([^,]+)/)[1];
  const [head, claims, sig, ...rest] = jwt.split(".");
  assert.equal(rest.length, 0);
  const header = JSON.parse(Buffer.from(head, "base64url").toString("utf8"));
  const body = JSON.parse(Buffer.from(claims, "base64url").toString("utf8"));
  assert.deepEqual(header, { typ: "JWT", alg: "ES256" });
  assert.equal(body.aud, "https://webkitpush.cloud.apple.com");
  assert.equal(body.sub, vapid.subject);
  assert.ok(body.exp > Math.floor(Date.now() / 1000));
  assert.ok(body.exp <= Math.floor(Date.now() / 1000) + 12 * 60 * 60);

  const pub = Buffer.from(vapid.publicKey, "base64url");
  const vapidPubKey = crypto.createPublicKey({
    key: { kty: "EC", crv: "P-256", x: b64u(pub.subarray(1, 33)), y: b64u(pub.subarray(33, 65)) },
    format: "jwk",
  });
  const verified = crypto.verify(
    "sha256",
    Buffer.from(`${head}.${claims}`, "utf8"),
    { key: vapidPubKey, dsaEncoding: "ieee-p1363" },
    Buffer.from(sig, "base64url")
  );
  assert.equal(verified, true);

  // signVapidJwt alone: wrong-endpoint audience still tracks its own origin
  const jwt2 = signVapidJwt({ endpoint: "https://push.example.test/a/b", vapid });
  const claims2 = JSON.parse(Buffer.from(jwt2.split(".")[1], "base64url").toString("utf8"));
  assert.equal(claims2.aud, "https://push.example.test");
});

test("gone subscriptions are reported for pruning", async () => {
  const vapid = generateVapidKeys();
  const res = await sendPush({
    subscription: makeSubscription(),
    payload: buildPushPayload(CARD_ID),
    vapid,
    fetchImpl: async () => ({ status: 410 }),
  });
  assert.deepEqual(res, { ok: false, status: 410, gone: true });
});

// ---------- server integration (fake sender, no real push service) ----------

let stateDir;
let server;
let base;
let pushCalls;

before(async () => {
  stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "eac-push-"));
  const kp = await generateApprovalKeypair();
  const fingerprint = await keyFingerprint(kp.publicJwk);
  const authenticator = await createSimulatedPasskey({ rpId: "localhost" });
  const passphrase = randomBytes(18).toString("base64url"); // throwaway, memory only
  const prfOutput = randomBytes(32);
  const prfSalt = randomBytes(32);
  const passSalt = randomBytes(16);
  const regCard = {
    v: 1,
    created_at: new Date().toISOString(),
    fingerprint,
    approval_public_jwk: { kty: "RSA", n: kp.publicJwk.n, e: kp.publicJwk.e, alg: "RSA-OAEP-256" },
    passkey: {
      credential_id: authenticator.credentialId,
      public_key_spki: authenticator.publicKeySpki,
      rp_id: "localhost",
      user_verification: "required",
      alg: "ES256",
    },
    wrapped: {
      prf: await wrapApprovalKeyWithPrf(kp.privateJwk, prfOutput, prfSalt),
      passphrase: await wrapApprovalKeyWithPassphrase(kp.privateJwk, passphrase, passSalt),
    },
    prf_status: "ok",
    prf_salt: b64u(prfSalt),
    passphrase_salt: b64u(passSalt),
    passphrase_iterations: PBKDF2_ITERATIONS,
  };
  await registerCard({ stateDir, card: regCard });

  pushCalls = [];
  server = createServer({
    stateDir,
    pushSender: async (subscription, payload) => {
      pushCalls.push({ subscription, payload });
      return { ok: true, status: 201, gone: false };
    },
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  await new Promise((resolve) => server.close(resolve));
});

test("server serves PWA assets: manifest, service worker, icons", async () => {
  const manifestRes = await fetch(`${base}/manifest.webmanifest`);
  assert.equal(manifestRes.status, 200);
  assert.ok((manifestRes.headers.get("content-type") || "").includes("application/manifest+json"));
  const manifest = await manifestRes.json();
  assert.ok(manifest.name.length > 0);
  assert.equal(manifest.short_name, "Keycard");
  assert.equal(manifest.start_url, "/");
  assert.equal(manifest.scope, "/");
  assert.equal(manifest.display, "standalone");
  assert.deepEqual(
    manifest.icons.map((i) => i.sizes).sort(),
    ["192x192", "512x512"]
  );

  const swRes = await fetch(`${base}/sw.js`);
  assert.equal(swRes.status, 200);
  assert.ok((swRes.headers.get("content-type") || "").includes("javascript"));
  assert.equal(swRes.headers.get("service-worker-allowed"), "/");
  const sw = await swRes.text();
  assert.ok(sw.includes('addEventListener("push"'));
  assert.ok(sw.includes("notificationclick"));
  assert.ok(sw.includes("showNotification"));
  assert.equal(sw.includes(DUMMY_TOKEN), false);
  assert.equal(sw.includes(ACTION), false);

  for (const [pathName, size] of [["/icon-192.png", 192], ["/icon-512.png", 512], ["/apple-touch-icon.png", 180]]) {
    const res = await fetch(`${base}${pathName}`);
    assert.equal(res.status, 200, pathName);
    assert.ok((res.headers.get("content-type") || "").includes("image/png"), pathName);
    const buf = Buffer.from(await res.arrayBuffer());
    assert.deepEqual([...buf.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], pathName);
    assert.equal(buf.readUInt32BE(16), size, `${pathName} width`);
    assert.equal(buf.readUInt32BE(20), size, `${pathName} height`);
  }

  const page = await fetch(`${base}/`);
  assert.equal(page.status, 200);
  const csp = page.headers.get("content-security-policy") || "";
  assert.ok(csp.includes("worker-src 'self'"), csp);
  assert.ok(csp.includes("manifest-src 'self'"), csp);
  assert.ok(csp.includes("connect-src 'self'"), csp);
  const html = await page.text();
  assert.ok(html.includes('<link rel="manifest" href="/manifest.webmanifest">'));
  assert.ok(html.includes('<link rel="apple-touch-icon" href="/apple-touch-icon.png">'));
  assert.ok(html.includes('id="btnPushEnable"'));
  assert.ok(html.includes("serviceWorker"));
  assert.ok(html.includes('register("/sw.js"'));
  assert.ok(html.includes("Notification.requestPermission"));
  assert.ok(html.includes("applicationServerKey"));
  assert.ok(html.includes('fetch("/push/subscriptions"'));
  assert.ok(html.includes('get("card_id")'));
  assert.equal(html.includes(DUMMY_TOKEN), false);
});

test("VAPID public key endpoint never serves the private key", async () => {
  const res = await fetch(`${base}/push/public-key`);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.deepEqual(Object.keys(body), ["publicKey"]);
  assert.equal(Buffer.from(body.publicKey, "base64url").length, 65);
  const stored = JSON.parse(fs.readFileSync(path.join(stateDir, "vapid-private.json"), "utf8"));
  assert.equal(body.publicKey, stored.publicKey);
  const raw = JSON.stringify(body);
  assert.equal(raw.includes(stored.privateKey), false);
  assert.equal(raw.includes("private"), false);
});

test("subscription endpoint: store, dedupe, reject bad, delete", async () => {
  const bad = await fetch(`${base}/push/subscriptions`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ endpoint: "http://insecure.example.test/x", keys: { p256dh: "AA", auth: "AA" } }),
  });
  assert.equal(bad.status, 400);

  const sub = makeSubscription();
  const ok = await fetch(`${base}/push/subscriptions`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(sub),
  });
  assert.equal(ok.status, 200);
  assert.equal(loadSubscriptions(stateDir).length, 1);

  // same endpoint, fresh keys: replaces, still one subscription
  const sub2 = makeSubscription(sub.endpoint);
  const ok2 = await fetch(`${base}/push/subscriptions`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(sub2),
  });
  assert.equal(ok2.status, 200);
  const stored = loadSubscriptions(stateDir);
  assert.equal(stored.length, 1);
  assert.equal(stored[0].keys.p256dh, sub2.keys.p256dh);
  const fileText = fs.readFileSync(path.join(stateDir, "push-subscriptions.json"), "utf8");
  assert.equal(fileText.includes(DUMMY_TOKEN), false);

  // wrong method on the collection is a 405, not a silent 404-store
  assert.equal((await fetch(`${base}/push/subscriptions`)).status, 405);
});

test("new card creation pushes only {card_id, url}; bad card pushes nothing", async () => {
  pushCalls.length = 0;
  const badCard = await fetch(`${base}/cards`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ v: 1, card_id: CARD_ID }),
  });
  assert.equal(badCard.status, 400);
  assert.equal(pushCalls.length, 0);

  const card = await createCard({ stateDir, actionText: ACTION });
  const res = await fetch(`${base}/cards`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(card),
  });
  assert.equal(res.status, 200);
  assert.equal(pushCalls.length, 1);
  const { subscription, payload } = pushCalls[0];
  assert.equal(subscription.endpoint, "https://push.example.test/sub/1");
  assert.deepEqual(Object.keys(payload).sort(), ["card_id", "url"]);
  assert.equal(payload.card_id, card.card_id);
  assert.equal(payload.url, `/?card_id=${card.card_id}`);
  const payloadText = JSON.stringify(payload);
  for (const leak of [DUMMY_TOKEN, ACTION, card.challenge, card.nonce, card.envelope_sha256, card.envelope.ciphertext]) {
    assert.equal(payloadText.includes(leak), false, `push payload leaked: ${String(leak).slice(0, 24)}`);
  }

  // after DELETE, creation still succeeds and pushes to nobody
  const del = await fetch(`${base}/push/subscriptions`, {
    method: "DELETE",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ endpoint: subscription.endpoint }),
  });
  assert.equal(del.status, 200);
  assert.equal(loadSubscriptions(stateDir).length, 0);
  const card2 = await createCard({ stateDir, actionText: ACTION });
  const res2 = await fetch(`${base}/cards`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(card2),
  });
  assert.equal(res2.status, 200);
  assert.equal(pushCalls.length, 1, "no subscription, no push");
});

// ---------- service worker behaviour (simulated, no browser) ----------

function loadServiceWorker() {
  const handlers = {};
  const notifications = [];
  const opened = [];
  let navigatedTo = null;
  let focused = false;
  const swClients = [
    {
      url: `${base}/`,
      focus: async () => { focused = true; },
      navigate: async (u) => { navigatedTo = u; },
    },
  ];
  const selfFake = {
    addEventListener: (name, fn) => { handlers[name] = fn; },
    skipWaiting: async () => {},
    clients: {
      claim: async () => {},
      matchAll: async () => swClients,
      openWindow: async (u) => { opened.push(u); },
    },
    registration: {
      showNotification: async (title, opts) => { notifications.push({ title, opts }); },
      pushManager: { subscribe: async () => { throw new Error("not in test"); } },
    },
  };
  const sandbox = { self: selfFake, console, URLSearchParams, fetch: async () => { throw new Error("no network in test"); } };
  vm.createContext(sandbox);
  const code = fs.readFileSync(path.join(REPO, "phone", "sw.js"), "utf8");
  vm.runInContext(code, sandbox, { filename: "sw.js" });
  return { handlers, notifications, opened, get navigatedTo() { return navigatedTo; }, get focused() { return focused; } };
}

test("service worker: push shows a generic notification; click opens the card link only", async () => {
  const sw = loadServiceWorker();
  assert.equal(typeof sw.handlers.push, "function");
  assert.equal(typeof sw.handlers.notificationclick, "function");

  let waited = null;
  sw.handlers.push({
    data: { json: () => ({ card_id: CARD_ID, url: `/?card_id=${CARD_ID}` }) },
    waitUntil: (p) => { waited = p; },
  });
  await waited;
  assert.equal(sw.notifications.length, 1);
  const { title, opts } = sw.notifications[0];
  assert.equal(title, "Encrypted Approval Cards");
  assert.equal(opts.body.includes(DUMMY_TOKEN), false);
  assert.equal(opts.body.includes("WORKSHOP"), false);
  assert.equal(opts.data.card_id, CARD_ID);
  assert.equal(opts.data.url, `/?card_id=${CARD_ID}`);
  assert.equal(opts.tag, `eac-card-${CARD_ID}`);

  // a hostile payload url is replaced by the derived same-origin link
  let waited2 = null;
  sw.handlers.push({
    data: { json: () => ({ card_id: CARD_ID, url: "https://evil.example.test/steal" }) },
    waitUntil: (p) => { waited2 = p; },
  });
  await waited2;
  assert.equal(sw.notifications[1].opts.data.url, `/?card_id=${CARD_ID}`);

  // malformed payload: generic link to the page itself, no crash
  let waited3 = null;
  sw.handlers.push({
    data: { json: () => { throw new Error("not json"); } },
    waitUntil: (p) => { waited3 = p; },
  });
  await waited3;
  assert.equal(sw.notifications[2].opts.data.url, "/");

  // click: focuses the open window and navigates it to the card link
  let waited4 = null;
  let closed = false;
  sw.handlers.notificationclick({
    notification: {
      close: () => { closed = true; },
      data: { card_id: CARD_ID, url: `/?card_id=${CARD_ID}` },
    },
    waitUntil: (p) => { waited4 = p; },
  });
  await waited4;
  assert.equal(closed, true);
  assert.equal(sw.focused, true);
  assert.equal(sw.navigatedTo, `/?card_id=${CARD_ID}`);
  assert.equal(sw.opened.length, 0);
});

test("manifest file on disk matches the served PWA shape", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(REPO, "phone", "manifest.webmanifest"), "utf8"));
  assert.equal(manifest.name, "Keycard — Encrypted Approval Cards");
  assert.equal(manifest.display, "standalone");
  assert.ok(manifest.icons.every((i) => i.src.startsWith("/")));
  assert.equal(JSON.stringify(manifest).includes(DUMMY_TOKEN), false);
});
