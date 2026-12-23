// Hybrid card envelope (AEAD), used for approval cards AND the registration
// card's dummy proof envelope.
//
//   content key : fresh AES-256-GCM key per card
//   plaintext   : canonical JSON {v, card_id, exact_action, nonce, issued_at, expires_at}
//   header      : canonical JSON {v, card_id, alg, recipient_fingerprint, expires_at}
//                 -> its UTF-8 bytes are the AES-GCM additional authenticated data
//   wrapped_key : AES content key RSA-OAEP(SHA-256) encrypted to the approval public key
//   envelope    : {v, header, wrapped_key, iv, ciphertext} (base64url)
//
// Any edit to the header, ciphertext, IV or wrapped key breaks decryption.
// The agent writes the envelope and never persists the plaintext action.

import {
  canonicalBytes,
  canonicalJSON,
  b64u,
  unb64u,
  randomBytes,
  randomUUIDv4,
  sha256B64u,
  utf8,
  utf8Decode,
} from "./canonical.mjs";

export const ENVELOPE_VERSION = 1;
export const ENVELOPE_ALG = "RSA-OAEP-256+A256GCM";
export const ACTION_MAX_CHARS = 2000;
export const CARD_TTL_MS = 5 * 60 * 1000;
export const IV_BYTES = 12;
export const NONCE_BYTES = 16;

export class ActionTooLongError extends Error {
  constructor(length) {
    super(
      `action is ${length} characters; cap is ${ACTION_MAX_CHARS} and truncation is never used`,
    );
    this.name = "ActionTooLongError";
    this.code = "ACTION_TOO_LONG";
    this.length = length;
  }
}

/** Refuse over-cap actions at creation; never truncate. */
export function assertActionAllowed(exactAction) {
  if (typeof exactAction !== "string") throw new TypeError("action must be a string");
  if (exactAction.length === 0) throw new TypeError("action must not be empty");
  if (exactAction.length > ACTION_MAX_CHARS) throw new ActionTooLongError(exactAction.length);
  return exactAction;
}

export function envelopeSha256B64u(envelope) {
  return sha256B64u(canonicalBytes(envelope));
}

export function buildHeader({ cardId, recipientFingerprint, expiresAt }) {
  return {
    v: ENVELOPE_VERSION,
    card_id: cardId,
    alg: ENVELOPE_ALG,
    recipient_fingerprint: recipientFingerprint,
    expires_at: expiresAt,
  };
}

/**
 * Encrypt one card to the approval public key.
 * Returns { envelope, cardId, nonce, issuedAt, expiresAt }.
 */
export async function encryptCard({
  exactAction,
  recipientPublicJwk,
  recipientFingerprint,
  cardId = randomUUIDv4(),
  nonce = b64u(randomBytes(NONCE_BYTES)),
  issuedAt = new Date(),
  ttlMs = CARD_TTL_MS,
}) {
  assertActionAllowed(exactAction);
  const issuedAtIso = issuedAt.toISOString();
  const expiresAtIso = new Date(issuedAt.getTime() + ttlMs).toISOString();

  const header = buildHeader({ cardId, recipientFingerprint, expiresAt: expiresAtIso });
  const headerBytes = canonicalBytes(header);

  const plaintext = {
    v: ENVELOPE_VERSION,
    card_id: cardId,
    exact_action: exactAction,
    nonce,
    issued_at: issuedAtIso,
    expires_at: expiresAtIso,
  };

  const contentKey = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"],
  );
  const iv = randomBytes(IV_BYTES);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: headerBytes, tagLength: 128 },
    contentKey,
    utf8(canonicalJSON(plaintext)),
  );

  const recipientKey = await crypto.subtle.importKey(
    "jwk",
    recipientPublicJwk,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"],
  );
  const rawContentKey = await crypto.subtle.exportKey("raw", contentKey);
  const wrappedKey = await crypto.subtle.encrypt(
    { name: "RSA-OAEP" },
    recipientKey,
    rawContentKey,
  );

  const envelope = {
    v: ENVELOPE_VERSION,
    header,
    wrapped_key: b64u(new Uint8Array(wrappedKey)),
    iv: b64u(iv),
    ciphertext: b64u(new Uint8Array(ciphertext)),
  };

  return { envelope, cardId, nonce, issuedAt: issuedAtIso, expiresAt: expiresAtIso };
}

function assertEnvelopeShape(envelope) {
  if (!envelope || typeof envelope !== "object") throw new TypeError("envelope missing");
  if (envelope.v !== ENVELOPE_VERSION) throw new TypeError("envelope version mismatch");
  const h = envelope.header;
  if (!h || typeof h !== "object") throw new TypeError("envelope header missing");
  if (h.v !== ENVELOPE_VERSION) throw new TypeError("header version mismatch");
  if (h.alg !== ENVELOPE_ALG) throw new TypeError("header alg mismatch");
  for (const f of ["wrapped_key", "iv", "ciphertext"]) {
    if (typeof envelope[f] !== "string") throw new TypeError(`envelope ${f} missing`);
  }
  for (const f of ["card_id", "recipient_fingerprint", "expires_at"]) {
    if (typeof h[f] !== "string") throw new TypeError(`header ${f} missing`);
  }
}

/**
 * Decrypt one card with the approval private key.
 * Throws on any tamper/shape failure; the caller shows a generic failure line.
 */
export async function decryptCard(envelope, privateKey) {
  assertEnvelopeShape(envelope);
  const headerBytes = canonicalBytes(envelope.header);

  const rawContentKey = await crypto.subtle.decrypt(
    { name: "RSA-OAEP" },
    privateKey,
    unb64u(envelope.wrapped_key),
  );
  const contentKey = await crypto.subtle.importKey(
    "raw",
    rawContentKey,
    { name: "AES-GCM" },
    false,
    ["decrypt"],
  );
  const plaintext = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: unb64u(envelope.iv),
      additionalData: headerBytes,
      tagLength: 128,
    },
    contentKey,
    unb64u(envelope.ciphertext),
  );

  const card = JSON.parse(utf8Decode(new Uint8Array(plaintext)));
  if (!card || card.v !== ENVELOPE_VERSION) throw new TypeError("plaintext version mismatch");
  if (card.card_id !== envelope.header.card_id) {
    throw new TypeError("plaintext card_id does not match header");
  }
  if (card.expires_at !== envelope.header.expires_at) {
    throw new TypeError("plaintext expires_at does not match header");
  }
  if (typeof card.exact_action !== "string") throw new TypeError("plaintext action missing");
  return card;
}
