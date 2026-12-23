// Zero-dependency Web Push sender for dummy approval-card notifications.
//
// Scope (dummy only): a push carries ONLY a card id and the same-origin
// link to the phone page for that card (`/?card_id=<uuid>`). It never
// carries the action text, the envelope, the challenge, or the nonce.
// The card itself stays encrypted at rest/server-side exactly as before.
//
// Protocol: RFC 8291 (aes128gcm content encoding) + RFC 8292 (VAPID),
// using only node:crypto. No third-party push library is added, matching
// the repo's zero-dependency rule. Real delivery to a phone is measured
// only at the on-device gate (home-screen app + granted permission);
// tests here use a fake fetch / fake sender and never contact a push
// service with a real subscription.
//
// VAPID keys: persisted under <stateDir>/vapid-private.json (mode 0600,
// inside the gitignored state dir) so a subscription made against one
// public key stays valid across server restarts. EAC_VAPID_PUBLIC_KEY +
// EAC_VAPID_PRIVATE_KEY + EAC_VAPID_SUBJECT env vars override the file.
// The private key is never served by any route and never logged.

import {
  createCipheriv,
  createECDH,
  createHmac,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  randomBytes as nodeRandomBytes,
  sign as nodeSign,
} from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { b64u, isUuidV4, unb64u } from "./canonical.mjs";

export const DEFAULT_VAPID_SUBJECT = "mailto:encrypted-approval-cards@localhost";
export const MAX_SUBSCRIPTIONS = 20;
const RECORD_SIZE = 4096;
const PUSH_TTL_SECONDS = 300; // cards live 5 minutes; a stale push is useless

// ---------- VAPID keys ----------

function publicBytesFromJwk(jwk) {
  const x = unb64u(jwk.x);
  const y = unb64u(jwk.y);
  if (x.length !== 32 || y.length !== 32) throw new Error("bad EC point");
  return Buffer.concat([Buffer.from([0x04]), Buffer.from(x), Buffer.from(y)]);
}

function publicBytesFromPrivate(privateBytes) {
  const ecdh = createECDH("prime256v1");
  ecdh.setPrivateKey(Buffer.from(privateBytes));
  const pub = ecdh.getPublicKey();
  if (pub.length !== 65 || pub[0] !== 0x04) throw new Error("cannot derive VAPID public key");
  return Buffer.from(pub);
}

/** Generate a fresh VAPID keypair (uncompressed P-256 public point + raw d). */
export function generateVapidKeys(subject = DEFAULT_VAPID_SUBJECT) {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const pubJwk = publicKey.export({ format: "jwk" });
  const privJwk = privateKey.export({ format: "jwk" });
  return {
    publicKey: b64u(publicBytesFromJwk(pubJwk)),
    privateKey: privJwk.d,
    subject,
  };
}

function validateVapid(vapid) {
  if (!vapid || typeof vapid.publicKey !== "string" || typeof vapid.privateKey !== "string") {
    throw new Error("vapid keys missing (publicKey/privateKey)");
  }
  const pub = unb64u(vapid.publicKey);
  const priv = unb64u(vapid.privateKey);
  if (pub.length !== 65 || pub[0] !== 0x04) throw new Error("vapid publicKey must be a 65-byte uncompressed P-256 point");
  if (priv.length !== 32) throw new Error("vapid privateKey must be 32 bytes");
  const derived = publicBytesFromPrivate(priv);
  if (!derived.equals(Buffer.from(pub))) throw new Error("vapid keys do not match");
  if (typeof vapid.subject !== "string" || !/^(mailto:|https:\/\/)/.test(vapid.subject)) {
    throw new Error("vapid subject must be a mailto: or https: URI");
  }
  return { publicKey: vapid.publicKey, privateKey: vapid.privateKey, subject: vapid.subject };
}

function writeJsonAtomic(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(tmp, file);
}

/**
 * Load VAPID keys from env, else <stateDir>/vapid-private.json, else
 * generate + persist a fresh pair. The private key stays on disk only.
 */
export function loadOrCreateVapidKeys(stateDir, { env = process.env } = {}) {
  if (env.EAC_VAPID_PUBLIC_KEY && env.EAC_VAPID_PRIVATE_KEY) {
    return validateVapid({
      publicKey: env.EAC_VAPID_PUBLIC_KEY,
      privateKey: env.EAC_VAPID_PRIVATE_KEY,
      subject: env.EAC_VAPID_SUBJECT || DEFAULT_VAPID_SUBJECT,
    });
  }
  const file = path.join(stateDir, "vapid-private.json");
  if (fs.existsSync(file)) {
    return validateVapid(JSON.parse(fs.readFileSync(file, "utf8")));
  }
  const vapid = validateVapid(generateVapidKeys(env.EAC_VAPID_SUBJECT || DEFAULT_VAPID_SUBJECT));
  writeJsonAtomic(file, vapid);
  return vapid;
}

function vapidPrivateKeyObject(vapid) {
  const pub = unb64u(vapid.publicKey);
  return createPrivateKey({
    key: {
      kty: "EC",
      crv: "P-256",
      x: b64u(pub.subarray(1, 33)),
      y: b64u(pub.subarray(33, 65)),
      d: vapid.privateKey,
    },
    format: "jwk",
  });
}

function ecPublicKeyObject(public65) {
  const bytes = Buffer.from(public65);
  if (bytes.length !== 65 || bytes[0] !== 0x04) throw new Error("bad uncompressed P-256 public point");
  return createPublicKey({
    key: {
      kty: "EC",
      crv: "P-256",
      x: b64u(bytes.subarray(1, 33)),
      y: b64u(bytes.subarray(33, 65)),
    },
    format: "jwk",
  });
}

// ---------- subscriptions ----------

/**
 * Validate + normalise a PushSubscription JSON object from the phone.
 * Only {endpoint, expirationTime, keys:{p256dh,auth}} is kept; every
 * other field is stripped. Throws on anything malformed.
 */
export function validateSubscription(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("subscription must be an object");
  const endpoint = raw.endpoint;
  if (typeof endpoint !== "string" || endpoint.length === 0 || endpoint.length > 2048) {
    throw new Error("subscription endpoint missing");
  }
  let url;
  try {
    url = new URL(endpoint);
  } catch {
    throw new Error("subscription endpoint is not a URL");
  }
  if (url.protocol !== "https:") throw new Error("subscription endpoint must be https");
  if (url.username || url.password) throw new Error("subscription endpoint must not carry credentials");
  const keys = raw.keys;
  if (!keys || typeof keys !== "object") throw new Error("subscription keys missing");
  const p256dh = unb64u(keys.p256dh);
  if (p256dh.length !== 65 || p256dh[0] !== 0x04) {
    throw new Error("subscription keys.p256dh must be a 65-byte uncompressed P-256 point");
  }
  const auth = unb64u(keys.auth);
  if (auth.length !== 16) throw new Error("subscription keys.auth must be 16 bytes");
  let expirationTime = null;
  if (raw.expirationTime !== null && raw.expirationTime !== undefined) {
    if (typeof raw.expirationTime !== "number" || !Number.isFinite(raw.expirationTime) || raw.expirationTime < 0) {
      throw new Error("subscription expirationTime must be null or a non-negative number");
    }
    expirationTime = raw.expirationTime;
  }
  return {
    endpoint,
    expirationTime,
    keys: { p256dh: keys.p256dh, auth: keys.auth },
  };
}

export function loadSubscriptions(stateDir) {
  const file = path.join(stateDir, "push-subscriptions.json");
  if (!fs.existsSync(file)) return [];
  const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
  const list = Array.isArray(parsed) ? parsed : parsed?.subscriptions;
  if (!Array.isArray(list)) return [];
  const out = [];
  for (const item of list) {
    try {
      out.push(validateSubscription(item));
    } catch {
      // drop malformed stored entries rather than failing every card
    }
  }
  return out;
}

export function saveSubscriptions(stateDir, subscriptions) {
  writeJsonAtomic(path.join(stateDir, "push-subscriptions.json"), { subscriptions });
}

/** Add/replace by endpoint. Returns the new list. Throws past the cap. */
export function upsertSubscription(subscriptions, subscription) {
  const next = subscriptions.filter((s) => s.endpoint !== subscription.endpoint);
  next.push(subscription);
  if (next.length > MAX_SUBSCRIPTIONS) {
    throw Object.assign(new Error("too many push subscriptions"), { status: 400 });
  }
  return next;
}

export function removeSubscription(subscriptions, endpoint) {
  return subscriptions.filter((s) => s.endpoint !== endpoint);
}

// ---------- payload ----------

/**
 * The ONLY payload a new-card push may carry: the card id and its
 * same-origin link. No action text, envelope, challenge, or nonce.
 */
export function buildPushPayload(cardId) {
  if (!isUuidV4(cardId)) throw new Error("card_id must be a UUID v4");
  return { card_id: cardId, url: `/?card_id=${cardId}` };
}

// ---------- RFC 8291 aes128gcm encryption ----------

function hkdfExtract(salt, ikm) {
  return createHmac("sha256", Buffer.from(salt)).update(Buffer.from(ikm)).digest();
}

function hkdfExpand(prk, info, length) {
  const parts = [];
  let t = Buffer.alloc(0);
  let done = 0;
  for (let counter = 1; done < length; counter += 1) {
    t = createHmac("sha256", Buffer.from(prk))
      .update(Buffer.concat([t, Buffer.from(info), Buffer.from([counter])]))
      .digest();
    parts.push(t);
    done += t.length;
  }
  return Buffer.concat(parts).subarray(0, length);
}

/**
 * Encrypt one push payload for one subscription (RFC 8291, aes128gcm,
 * single final record). Returns the HTTP body bytes:
 * salt(16) || rs(4, BE) || idlen(1)=65 || ephemeral public(65) || ct+tag.
 */
export function encryptPushPayload(payloadBytes, subscription, { salt = nodeRandomBytes(16) } = {}) {
  const sub = validateSubscription(subscription);
  const uaPublic = Buffer.from(unb64u(sub.keys.p256dh));
  const authSecret = Buffer.from(unb64u(sub.keys.auth));

  const ephemeral = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const asPublic = publicBytesFromJwk(ephemeral.publicKey.export({ format: "jwk" }));
  const sharedSecret = diffieHellman({
    privateKey: ephemeral.privateKey,
    publicKey: ecPublicKeyObject(uaPublic),
  });

  const prkKey = hkdfExtract(authSecret, sharedSecret);
  const context = Buffer.concat([
    Buffer.from("WebPush: info", "utf8"),
    Buffer.from([0x00]),
    uaPublic,
    asPublic,
  ]);
  const ikm = hkdfExpand(prkKey, context, 32);
  const prk = hkdfExtract(Buffer.from(salt), ikm);
  const cek = hkdfExpand(prk, Buffer.concat([Buffer.from("Content-Encoding: aes128gcm", "utf8"), Buffer.from([0x00])]), 16);
  const nonce = hkdfExpand(prk, Buffer.concat([Buffer.from("Content-Encoding: nonce", "utf8"), Buffer.from([0x00])]), 12);

  // final record: plaintext || 0x02 padding delimiter, then AES-128-GCM
  const record = Buffer.concat([Buffer.from(payloadBytes), Buffer.from([0x02])]);
  const cipher = createCipheriv("aes-128-gcm", cek, nonce);
  const ciphertext = Buffer.concat([cipher.update(record), cipher.final(), cipher.getAuthTag()]);

  const header = Buffer.alloc(16 + 4 + 1 + 65);
  Buffer.from(salt).copy(header, 0);
  header.writeUInt32BE(RECORD_SIZE, 16);
  header[20] = 65;
  asPublic.copy(header, 21);
  return Buffer.concat([header, ciphertext]);
}

// ---------- RFC 8292 VAPID ----------

/** Sign a VAPID JWT for one push endpoint. exp is capped at 12h. */
export function signVapidJwt({ endpoint, vapid, nowSeconds = Math.floor(Date.now() / 1000) }) {
  const checked = validateVapid(vapid);
  const aud = new URL(endpoint).origin;
  const header = { typ: "JWT", alg: "ES256" };
  const payload = { sub: checked.subject, aud, exp: nowSeconds + 12 * 60 * 60 };
  const signingInput = `${b64u(Buffer.from(JSON.stringify(header), "utf8"))}.${b64u(Buffer.from(JSON.stringify(payload), "utf8"))}`;
  const signature = nodeSign("sha256", Buffer.from(signingInput, "utf8"), {
    key: vapidPrivateKeyObject(checked),
    dsaEncoding: "ieee-p1363",
  });
  return `${signingInput}.${b64u(signature)}`;
}

// ---------- sending ----------

/**
 * Send one payload to one subscription. Returns
 * {ok, status, gone} and never throws for an HTTP-level refusal;
 * gone=true means the push service says the subscription is dead
 * (404/410) and the caller should drop it.
 */
export async function sendPush({
  subscription,
  payload,
  vapid,
  fetchImpl = fetch,
  nowSeconds = Math.floor(Date.now() / 1000),
  timeoutMs = 5000,
}) {
  const sub = validateSubscription(subscription);
  const body = encryptPushPayload(Buffer.from(JSON.stringify(payload), "utf8"), sub);
  const jwt = signVapidJwt({ endpoint: sub.endpoint, vapid, nowSeconds });
  const res = await fetchImpl(sub.endpoint, {
    method: "POST",
    headers: {
      authorization: `vapid t=${jwt}, k=${validateVapid(vapid).publicKey}`,
      "content-encoding": "aes128gcm",
      "content-type": "application/octet-stream",
      ttl: String(PUSH_TTL_SECONDS),
      urgency: "high",
    },
    body,
    signal: AbortSignal.timeout(timeoutMs),
  });
  const status = res?.status ?? 0;
  return { ok: status >= 200 && status < 300, status, gone: status === 404 || status === 410 };
}

/**
 * Send a new-card payload to every subscription. A custom pushSender
 * (tests / dummy) receives (subscription, payload) and returns
 * {ok, status, gone}; the default is sendPush. One failing
 * subscription never stops the others, and nothing here throws for a
 * single bad send — card creation must not fail because push did.
 */
export async function sendPushToSubscriptions({
  subscriptions,
  payload,
  vapid,
  fetchImpl = fetch,
  pushSender = null,
}) {
  const results = [];
  let remaining = [];
  for (const subscription of subscriptions) {
    try {
      const r = pushSender
        ? await pushSender(subscription, payload)
        : await sendPush({ subscription, payload, vapid, fetchImpl });
      results.push({ endpoint: subscription.endpoint, ok: !!r?.ok, status: r?.status ?? 200, gone: !!r?.gone });
      if (!r?.gone) remaining.push(subscription);
    } catch {
      results.push({ endpoint: subscription.endpoint, ok: false, status: 0, gone: false });
      remaining.push(subscription);
    }
  }
  return { results, remaining };
}
