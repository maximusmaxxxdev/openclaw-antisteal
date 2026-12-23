// Decision binding + WebAuthn assertion verification.
//
// The passkey signs a binding that covers: the fresh per-card challenge, the
// card id, the SHA-256 of the exact envelope bytes, the decision, the envelope
// expiry and the nonce. The WebAuthn challenge is SHA-256(canonical(binding)),
// so the browser's clientDataJSON.challenge commits to all of it. A signature
// that verified for one card therefore cannot be replayed against another card,
// another decision, or another expiry without the challenge check failing.
//
// Verification order (per PLAN.md §3):
//   signature -> challenge -> envelope hash -> card id/nonce -> expiry ->
//   nonce ledger -> decision == approve.
//
// createSimulatedPasskey()/simulateAssertion() exist for Node tests only: the
// real authenticator is Mike's phone passkey (gates G0/G7). They are never used
// by the phone page or by agent/verify-and-run-dummy.mjs at runtime.

import {
  canonicalBytes,
  canonicalJSON,
  b64u,
  unb64u,
  randomBytes,
  sha256,
  utf8,
} from "./canonical.mjs";

export const BINDING_VERSION = 1;
export const DECISIONS = Object.freeze(["approve", "refuse"]);
export const REQUIRED_FLAGS = 0x05; // UP | UV
export const MAX_REPLY_BYTES = 64 * 1024;

export function buildBinding({
  cardId,
  envelopeSha256,
  decision,
  expiresAt,
  nonce,
  challenge,
}) {
  if (!DECISIONS.includes(decision)) throw new TypeError(`invalid decision: ${decision}`);
  for (const [k, v] of Object.entries({ cardId, envelopeSha256, expiresAt, nonce, challenge })) {
    if (typeof v !== "string" || v.length === 0) throw new TypeError(`binding ${k} required`);
  }
  return {
    v: BINDING_VERSION,
    card_id: cardId,
    envelope_sha256: envelopeSha256,
    decision,
    expires_at: expiresAt,
    nonce,
    challenge,
  };
}

/** The WebAuthn challenge: SHA-256 over the canonical binding. */
export function challengeFromBinding(binding) {
  return sha256(canonicalBytes(binding));
}

/** clientDataJSON in WebAuthn shape (type/challenge/origin/crossOrigin). */
export function buildClientDataJSON({ binding, type = "webauthn.get", origin, crossOrigin = false }) {
  return canonicalJSON({
    type,
    challenge: b64u(challengeFromBinding(binding)),
    origin,
    crossOrigin,
  });
}

export function rpIdHash(rpId) {
  return sha256(utf8(rpId));
}

/** authenticatorData = rpIdHash(32) || flags(1) || signCount(4 BE). */
export function makeAuthenticatorData({ rpId, flags = REQUIRED_FLAGS, signCount = 0 }) {
  const out = new Uint8Array(37);
  out.set(rpIdHash(rpId), 0);
  out[32] = flags;
  new DataView(out.buffer).setUint32(33, signCount >>> 0, false);
  return out;
}

function concatBytes(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

async function importEs256PublicKey(spkiBytes) {
  return crypto.subtle.importKey(
    "spki",
    spkiBytes,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
}

function pad32(bytes) {
  const out = new Uint8Array(32);
  const trimmed = bytes.length > 32 ? bytes.slice(bytes.length - 32) : bytes;
  out.set(trimmed, 32 - trimmed.length);
  return out;
}

/**
 * WebAuthn authenticators (and Safari/Chrome) emit ECDSA signatures as ASN.1
 * DER (0x30 … 0x02 r 0x02 s); WebCrypto verify() expects IEEE P1363 r||s (64
 * bytes for P-256). Normalise DER to raw here so real assertions verify.
 */
export function normalizeEcdsaSignature(sig) {
  if (sig.length === 64) return sig;
  if (sig.length < 8 || sig[0] !== 0x30) throw new TypeError("unrecognised ECDSA signature encoding");
  let pos = 2;
  if (sig[1] & 0x80) {
    const n = sig[1] & 0x7f;
    if (n !== 1) throw new TypeError("unsupported DER length form");
    pos = 2 + n;
  }
  if (sig[pos] !== 0x02) throw new TypeError("DER: missing r integer");
  const rLen = sig[pos + 1];
  const r = sig.slice(pos + 2, pos + 2 + rLen);
  pos = pos + 2 + rLen;
  if (sig[pos] !== 0x02) throw new TypeError("DER: missing s integer");
  const sLen = sig[pos + 1];
  const s = sig.slice(pos + 2, pos + 2 + sLen);
  if (r.length === 0 || s.length === 0) throw new TypeError("DER: empty integer");
  const out = new Uint8Array(64);
  out.set(pad32(r), 0);
  out.set(pad32(s), 32);
  return out;
}

export async function verifyAssertionSignature({
  clientDataJSONBytes,
  authenticatorData,
  signature,
  publicKeySpki,
}) {
  const key = await importEs256PublicKey(unb64u(publicKeySpki));
  const rawSig = normalizeEcdsaSignature(unb64u(signature));
  return crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    rawSig,
    concatBytes(unb64u(authenticatorData), sha256(clientDataJSONBytes)),
  );
}

function parseClientData(bytes) {
  const obj = JSON.parse(new TextDecoder().decode(bytes));
  if (!obj || typeof obj !== "object") throw new TypeError("clientDataJSON is not an object");
  if (typeof obj.challenge !== "string") throw new TypeError("clientDataJSON challenge missing");
  return obj;
}

function fail(reason) {
  return { ok: false, reason };
}

/**
 * Full reply verification against the stored card + registry.
 * `consumedNonces` is the set/array of nonces already consumed in the ledger.
 * Returns { ok, reason?, envelopeSha256?, binding? }.
 */
export async function verifyReply({
  reply,
  card,
  registry,
  now = Date.now(),
  consumedNonces = [],
  expectedOrigin = null,
}) {
  // ---- shape ----
  if (!reply || typeof reply !== "object" || reply.v !== 1) return fail("malformed_reply");
  if (!reply.binding || typeof reply.binding !== "object") return fail("malformed_reply");
  if (!card || typeof card !== "object" || !card.envelope) return fail("malformed_card");
  if (!registry || !registry.passkey || !registry.passkey.public_key_spki) {
    return fail("malformed_registry");
  }
  for (const f of ["credential_id", "client_data_json", "authenticator_data", "signature"]) {
    if (typeof reply[f] !== "string") return fail("malformed_reply");
  }
  if (reply.credential_id !== registry.passkey.credential_id) {
    return fail("credential_mismatch");
  }

  // ---- 1. signature (over authenticatorData || SHA-256(clientDataJSON bytes)) ----
  let clientDataBytes;
  let clientData;
  try {
    clientDataBytes = unb64u(reply.client_data_json);
    clientData = parseClientData(clientDataBytes);
  } catch {
    return fail("malformed_client_data");
  }
  let signatureOk = false;
  try {
    signatureOk = await verifyAssertionSignature({
      clientDataJSONBytes: clientDataBytes,
      authenticatorData: reply.authenticator_data,
      signature: reply.signature,
      publicKeySpki: registry.passkey.public_key_spki,
    });
  } catch {
    return fail("bad_signature");
  }
  if (!signatureOk) return fail("bad_signature");

  // ---- 2. challenge match: clientDataJSON.challenge == SHA-256(binding) ----
  const binding = reply.binding;
  const expectedChallenge = b64u(challengeFromBinding(binding));
  if (clientData.challenge !== expectedChallenge) return fail("challenge_mismatch");
  if (clientData.type !== "webauthn.get") return fail("client_data_type");
  if (expectedOrigin && clientData.origin !== expectedOrigin) return fail("origin_mismatch");

  // ---- authenticator data: rpIdHash + user presence/verification flags ----
  let authData;
  try {
    authData = unb64u(reply.authenticator_data);
  } catch {
    return fail("malformed_authenticator_data");
  }
  if (authData.length < 37) return fail("malformed_authenticator_data");
  const rpHash = rpIdHash(registry.passkey.rp_id);
  for (let i = 0; i < 32; i += 1) {
    if (authData[i] !== rpHash[i]) return fail("rp_id_mismatch");
  }
  if ((authData[32] & REQUIRED_FLAGS) !== REQUIRED_FLAGS) {
    return fail("user_verification_missing");
  }

  // ---- 3. envelope hash equality with the stored card ----
  const envelopeSha256 = b64u(sha256(canonicalBytes(card.envelope)));
  if (binding.envelope_sha256 !== envelopeSha256) return fail("envelope_hash_mismatch");

  // ---- 4. card id / challenge / nonce match ----
  if (binding.card_id !== card.card_id) return fail("card_id_mismatch");
  if (binding.challenge !== card.challenge) return fail("challenge_mismatch");
  if (binding.nonce !== card.nonce) return fail("nonce_mismatch");
  if (binding.expires_at !== card.envelope.header.expires_at) {
    return fail("expiry_mismatch");
  }

  // ---- 5. not expired ----
  const expiresMs = Date.parse(card.envelope.header.expires_at);
  if (!Number.isFinite(expiresMs)) return fail("expiry_malformed");
  if (now >= expiresMs) return fail("expired");

  // ---- 6. nonce not consumed ----
  const consumed = consumedNonces instanceof Set ? consumedNonces : new Set(consumedNonces);
  if (consumed.has(card.nonce)) return fail("nonce_consumed");

  // ---- 7. decision must be approve ----
  if (binding.decision !== "approve") return fail("decision_not_approve");

  return { ok: true, envelopeSha256, binding };
}

// ---------------------------------------------------------------------------
// Test-only simulator of an authenticator (Node tests, never shipped paths).
// ---------------------------------------------------------------------------

export async function createSimulatedPasskey({ rpId = "localhost" } = {}) {
  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", keyPair.publicKey));
  return {
    rpId,
    credentialId: b64u(randomBytes(16)),
    publicKeySpki: b64u(spki),
    privateKey: keyPair.privateKey,
  };
}

export async function simulateAssertion({
  authenticator,
  binding,
  origin = "http://localhost",
  signCount = 1,
  flags = REQUIRED_FLAGS,
}) {
  const clientDataJSON = buildClientDataJSON({ binding, origin });
  const authData = makeAuthenticatorData({ rpId: authenticator.rpId, flags, signCount });
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    authenticator.privateKey,
    concatBytes(authData, sha256(utf8(clientDataJSON))),
  );
  return {
    v: 1,
    binding,
    credential_id: authenticator.credentialId,
    client_data_json: b64u(utf8(clientDataJSON)),
    authenticator_data: b64u(authData),
    signature: b64u(new Uint8Array(signature)),
    unwrap_path: "simulated-prf",
  };
}
