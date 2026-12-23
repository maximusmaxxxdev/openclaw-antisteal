// Dummy website password custody + dummy httpbin basic-auth login (gate G11).
//
// Custody (dummy scope, stated plainly): Mike chooses a dummy website
// password on the phone registration page. The page encrypts it with a fresh
// AES-256-GCM content key wrapped (RSA-OAEP/SHA-256) to the SERVER's website
// login public key. Only that ciphertext blob ever enters state/ (registry,
// registration card, cards, logs). The server private key lives only in
// <stateDir>/website-login-key.json (mode 0600, gitignored state/) and is
// never served by any route and never logged. The gated login tool
// (agent/gated-httpbin-login.mjs) decrypts in memory only AFTER the signed
// approval verifies and the nonce is consumed, uses the password once for
// the httpbin basic-auth call, and drops it. Claim limit, same shape as the
// skill-wrapper gate (PLAN.md G8): whoever holds this server key file could
// decrypt outside the gate; the gate proves this code path does not decrypt
// or log in before a verified approval. This is dummy credentials only.
//
// httpbin contract: GET /basic-auth/<user>/<password> with a matching
// Authorization: Basic header returns 200 {authenticated:true,...}; a wrong
// password returns 401. The password therefore appears in the request path
// by httpbin's API shape (dummy only) — callers must never log the URL, the
// headers, or any error that contains them. performDummyHttpbinLogin()
// sanitises every failure to a generic message.

import fs from "node:fs";
import path from "node:path";

import {
  b64u,
  canonicalBytes,
  canonicalJSON,
  randomBytes,
  unb64u,
  utf8,
  utf8Decode,
} from "./canonical.mjs";
import {
  generateApprovalKeypair,
  keyFingerprint,
  publicJwkSubset,
} from "./unwrap.mjs";

export const WEBSITE_LOGIN_VERSION = 1;
export const WEBSITE_LOGIN_KIND = "dummy-httpbin-basic-auth";
export const WEBSITE_LOGIN_ALG = "RSA-OAEP-256+A256GCM";
export const DUMMY_SITE = "https://httpbin.org";
export const DUMMY_USERNAME = "dummy";
export const DUMMY_PASSWORD_MIN_CHARS = 8;
export const DUMMY_PASSWORD_MAX_CHARS = 128;
export const WEBSITE_LOGIN_KEY_FILE = "website-login-key.json";

export function assertDummyPassword(password) {
  if (typeof password !== "string" || password.length === 0) {
    throw new TypeError("dummy website password is required");
  }
  if (password.length < DUMMY_PASSWORD_MIN_CHARS) {
    throw new TypeError(
      `dummy website password must be at least ${DUMMY_PASSWORD_MIN_CHARS} characters`,
    );
  }
  if (password.length > DUMMY_PASSWORD_MAX_CHARS) {
    throw new TypeError(
      `dummy website password must be at most ${DUMMY_PASSWORD_MAX_CHARS} characters`,
    );
  }
  // Dummy-only restrictions: printable ASCII, no whitespace/control, no "/"
  // (httpbin carries the dummy password as one path segment).
  if (!/^[\x21-\x7e]+$/.test(password) || password.includes("/")) {
    throw new TypeError(
      "dummy website password must be printable characters with no spaces and no slash",
    );
  }
  return password;
}

function writeJsonAtomic(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(tmp, file);
}

async function keysFromJwks(publicJwk, privateJwk) {
  const fingerprint = await keyFingerprint(publicJwk);
  return {
    v: WEBSITE_LOGIN_VERSION,
    public_jwk: publicJwkSubset(publicJwk),
    private_jwk: privateJwk,
    fingerprint,
  };
}

/**
 * Load <stateDir>/website-login-key.json, or generate + persist a fresh
 * RSA-OAEP keypair there (mode 0600). Returns {public_jwk, private_jwk,
 * fingerprint}. The private half is for the gated login tool only; the
 * server routes expose only {public_jwk, fingerprint, ...} metadata.
 */
export async function loadOrCreateWebsiteLoginKeys(stateDir) {
  const file = path.join(stateDir, WEBSITE_LOGIN_KEY_FILE);
  if (fs.existsSync(file)) {
    const stored = JSON.parse(fs.readFileSync(file, "utf8"));
    if (!stored || stored.v !== WEBSITE_LOGIN_VERSION) {
      throw new Error("website login key file version mismatch");
    }
    const checked = await keysFromJwks(stored.public_jwk, stored.private_jwk);
    if (stored.fingerprint && stored.fingerprint !== checked.fingerprint) {
      throw new Error("website login key fingerprint does not match its public key");
    }
    if (!stored.private_jwk || typeof stored.private_jwk.d !== "string") {
      throw new Error("website login key file carries no private key");
    }
    return checked;
  }
  const kp = await generateApprovalKeypair();
  const record = await keysFromJwks(kp.publicJwk, kp.privateJwk);
  writeJsonAtomic(file, {
    v: WEBSITE_LOGIN_VERSION,
    created_at: new Date().toISOString(),
    public_jwk: record.public_jwk,
    private_jwk: record.private_jwk,
    fingerprint: record.fingerprint,
  });
  return record;
}

function buildHeader({ recipientFingerprint }) {
  return {
    v: WEBSITE_LOGIN_VERSION,
    kind: WEBSITE_LOGIN_KIND,
    alg: WEBSITE_LOGIN_ALG,
    site: DUMMY_SITE,
    username: DUMMY_USERNAME,
    recipient_fingerprint: recipientFingerprint,
  };
}

/**
 * Encrypt Mike's chosen dummy password to the server website-login public
 * key. Returns the ciphertext-only blob stored in the registry. The
 * plaintext password is never part of the returned object.
 */
export async function encryptWebsitePassword({ password, recipientPublicJwk, recipientFingerprint }) {
  assertDummyPassword(password);
  if (!recipientPublicJwk || recipientPublicJwk.kty !== "RSA") {
    throw new TypeError("recipientPublicJwk must be an RSA public JWK");
  }
  const fingerprint =
    recipientFingerprint || (await keyFingerprint(recipientPublicJwk));
  const header = buildHeader({ recipientFingerprint: fingerprint });
  const plaintext = {
    v: WEBSITE_LOGIN_VERSION,
    site: DUMMY_SITE,
    username: DUMMY_USERNAME,
    password,
  };
  const contentKey = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"],
  );
  const iv = randomBytes(12);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: canonicalBytes(header), tagLength: 128 },
    contentKey,
    utf8(canonicalJSON(plaintext)),
  );
  const recipientKey = await crypto.subtle.importKey(
    "jwk",
    publicJwkSubset(recipientPublicJwk),
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"],
  );
  const wrappedKey = await crypto.subtle.encrypt(
    { name: "RSA-OAEP" },
    recipientKey,
    await crypto.subtle.exportKey("raw", contentKey),
  );
  return {
    v: WEBSITE_LOGIN_VERSION,
    kind: WEBSITE_LOGIN_KIND,
    alg: WEBSITE_LOGIN_ALG,
    site: DUMMY_SITE,
    username: DUMMY_USERNAME,
    recipient_fingerprint: fingerprint,
    header,
    wrapped_key: b64u(new Uint8Array(wrappedKey)),
    iv: b64u(iv),
    ciphertext: b64u(new Uint8Array(ciphertext)),
  };
}

function assertBlobShape(blob) {
  if (!blob || typeof blob !== "object") throw new TypeError("website login blob missing");
  if (blob.v !== WEBSITE_LOGIN_VERSION) throw new TypeError("website login blob version mismatch");
  if (blob.kind !== WEBSITE_LOGIN_KIND) throw new TypeError("website login blob kind mismatch");
  if (blob.alg !== WEBSITE_LOGIN_ALG) throw new TypeError("website login blob alg mismatch");
  if (blob.site !== DUMMY_SITE) throw new TypeError("website login blob site must be the dummy httpbin site");
  if (blob.username !== DUMMY_USERNAME) throw new TypeError("website login blob username must be the dummy user");
  for (const f of ["wrapped_key", "iv", "ciphertext", "recipient_fingerprint"]) {
    if (typeof blob[f] !== "string" || blob[f].length === 0) {
      throw new TypeError(`website login blob missing ${f}`);
    }
    unb64u(blob[f]);
  }
  const h = blob.header;
  if (!h || typeof h !== "object") throw new TypeError("website login blob header missing");
  const expected = buildHeader({ recipientFingerprint: blob.recipient_fingerprint });
  for (const [k, v] of Object.entries(expected)) {
    if (h[k] !== v) throw new TypeError(`website login blob header ${k} mismatch`);
  }
}

/** Validate a registry website_login blob. Throws on any shape/binding failure. */
export function validateWebsiteLoginBlob(blob, expectedFingerprint = null) {
  assertBlobShape(blob);
  if (expectedFingerprint && blob.recipient_fingerprint !== expectedFingerprint) {
    throw new Error(
      "website login blob recipient fingerprint does not match the server website login key",
    );
  }
  return blob;
}

async function importPrivateKey(privateKeyOrJwk) {
  if (!privateKeyOrJwk) throw new TypeError("website login private key missing");
  if (typeof privateKeyOrJwk === "object" && privateKeyOrJwk.kty === "RSA") {
    return crypto.subtle.importKey(
      "jwk",
      privateKeyOrJwk,
      { name: "RSA-OAEP", hash: "SHA-256" },
      false,
      ["decrypt"],
    );
  }
  return privateKeyOrJwk; // already a CryptoKey
}

/**
 * Decrypt the dummy password with the server website-login private key.
 * Returns the password string (memory only; callers drop it after one use).
 * Throws on any tamper/binding failure; messages never contain the password.
 */
export async function decryptWebsitePassword(blob, privateKeyOrJwk) {
  assertBlobShape(blob);
  const privateKey = await importPrivateKey(privateKeyOrJwk);
  const rawContentKey = await crypto.subtle.decrypt(
    { name: "RSA-OAEP" },
    privateKey,
    unb64u(blob.wrapped_key),
  );
  const contentKey = await crypto.subtle.importKey(
    "raw",
    rawContentKey,
    { name: "AES-GCM" },
    false,
    ["decrypt"],
  );
  const plaintextBytes = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: unb64u(blob.iv),
      additionalData: canonicalBytes(blob.header),
      tagLength: 128,
    },
    contentKey,
    unb64u(blob.ciphertext),
  );
  const plain = JSON.parse(utf8Decode(new Uint8Array(plaintextBytes)));
  if (!plain || plain.v !== WEBSITE_LOGIN_VERSION) throw new TypeError("website login plaintext version mismatch");
  if (plain.site !== blob.header.site) throw new TypeError("website login plaintext site mismatch");
  if (plain.username !== blob.header.username) throw new TypeError("website login plaintext username mismatch");
  return assertDummyPassword(plain.password);
}

export function dummyBasicAuthHeader(password, username = DUMMY_USERNAME) {
  assertDummyPassword(password);
  return `Basic ${Buffer.from(`${username}:${password}`, "utf8").toString("base64")}`;
}

/**
 * One dummy httpbin basic-auth login. Returns {ok, status, authenticated,
 * user} and never returns or throws anything containing the password, the
 * Authorization header, or the request URL. Network/parse failures throw a
 * single generic Error.
 */
export async function performDummyHttpbinLogin({
  password,
  fetchImpl = fetch,
  baseUrl = DUMMY_SITE,
  username = DUMMY_USERNAME,
  timeoutMs = 15000,
}) {
  assertDummyPassword(password);
  if (username !== DUMMY_USERNAME) throw new TypeError("dummy login username must be the dummy user");
  let base;
  try {
    base = new URL(baseUrl);
  } catch {
    throw new TypeError("dummy site base URL is invalid");
  }
  const isLoopback = ["127.0.0.1", "localhost", "::1"].includes(base.hostname);
  if (base.protocol !== "https:" && !(isLoopback && base.protocol === "http:")) {
    throw new TypeError("dummy site base URL must be https (loopback http is test-only)");
  }
  const origin = base.origin;
  const url = `${origin}/basic-auth/${encodeURIComponent(username)}/${encodeURIComponent(password)}`;
  let res;
  try {
    res = await fetchImpl(url, {
      method: "GET",
      headers: {
        authorization: dummyBasicAuthHeader(password, username),
        accept: "application/json",
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch {
    throw new Error("httpbin login request failed");
  }
  const status = res?.status ?? 0;
  if (status !== 200) {
    return { ok: false, status, authenticated: false, user: null };
  }
  let body;
  try {
    body = await res.json();
  } catch {
    throw new Error("httpbin login response was not JSON");
  }
  return {
    ok: body?.authenticated === true && body?.user === username,
    status,
    authenticated: body?.authenticated === true,
    user: typeof body?.user === "string" ? body.user : null,
  };
}
