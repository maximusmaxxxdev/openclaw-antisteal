// Wrap/unwrap of the ONE approval private key.
//
// Primary:   passkey PRF output (32 bytes from the authenticator, simulated in
//            Node tests) -> HKDF-SHA-256 -> AES-256-GCM wrap key.
// Fallback:  recovery passphrase -> PBKDF2-SHA-256 (pinned iterations) ->
//            HKDF-SHA-256 -> AES-256-GCM wrap key.
//
// Both wraps protect the same RSA-OAEP approval private key. The wrapped-blob
// format carries only public parameters (kdf, salt, iterations, info) and
// ciphertext. The blob's own metadata is the GCM additional data, so tampering
// with any of it breaks decryption; the distinct info strings and AAD kinds make
// cross-path confusion (PRF blob opened with a passphrase-derived key or vice
// versa) fail closed.
//
// PBKDF2_ITERATIONS is the single pinned constant: Node, the phone page and the
// tests must use this exact value. It is recorded in state.log at build step 1.

import {
  canonicalBytes,
  b64u,
  unb64u,
  randomBytes,
  sha256B64u,
  utf8,
} from "./canonical.mjs";

export const PBKDF2_ITERATIONS = 210000; // pinned 2026-12-17; used identically in page + tests
export const PBKDF2_HASH = "SHA-256";
export const PRF_SALT_BYTES = 32;
export const PASSPHRASE_SALT_BYTES = 16;
export const WRAP_IV_BYTES = 12;
export const WRAP_VERSION = 1;

export const WRAP_INFO = Object.freeze({
  prf: "eac-approval-wrap-prf-v1",
  passphrase: "eac-approval-wrap-passphrase-v1",
});

export const APPROVAL_KEY_ALG = Object.freeze({
  name: "RSA-OAEP",
  modulusLength: 3072,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: "SHA-256",
});

/** RSA-OAEP-3072 approval keypair. Private half is exported only to be wrapped. */
export async function generateApprovalKeypair() {
  const keyPair = await crypto.subtle.generateKey(APPROVAL_KEY_ALG, true, [
    "encrypt",
    "decrypt",
  ]);
  const publicJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const privateJwk = await crypto.subtle.exportKey("jwk", keyPair.privateKey);
  return { keyPair, publicJwk, privateJwk };
}

export function publicJwkSubset(jwk) {
  if (!jwk || jwk.kty !== "RSA" || typeof jwk.n !== "string" || typeof jwk.e !== "string") {
    throw new TypeError("publicJwkSubset: expected an RSA public JWK with n/e");
  }
  return { kty: "RSA", n: jwk.n, e: jwk.e };
}

/** Stable fingerprint of the approval public key: SHA-256 over {e,kty,n}. */
export async function keyFingerprint(publicJwk) {
  return sha256B64u(canonicalBytes(publicJwkSubset(publicJwk)));
}

function blobAad(meta) {
  return canonicalBytes({
    v: WRAP_VERSION,
    kind: meta.kind,
    kdf: meta.kdf,
    salt: meta.salt,
    iterations: meta.iterations ?? null,
    info: meta.info,
  });
}

export async function derivePrfWrapKey(prfOutput, salt) {
  if (!(prfOutput instanceof Uint8Array) || prfOutput.length < 32) {
    throw new TypeError("derivePrfWrapKey: PRF output must be >= 32 bytes");
  }
  if (!(salt instanceof Uint8Array) || salt.length !== PRF_SALT_BYTES) {
    throw new TypeError(`derivePrfWrapKey: salt must be ${PRF_SALT_BYTES} bytes`);
  }
  const base = await crypto.subtle.importKey("raw", prfOutput, "HKDF", false, [
    "deriveKey",
  ]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: utf8(WRAP_INFO.prf) },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function derivePassphraseWrapKey(
  passphrase,
  salt,
  iterations = PBKDF2_ITERATIONS,
) {
  if (typeof passphrase !== "string" || passphrase.length === 0) {
    throw new TypeError("derivePassphraseWrapKey: passphrase required");
  }
  if (!(salt instanceof Uint8Array) || salt.length !== PASSPHRASE_SALT_BYTES) {
    throw new TypeError(
      `derivePassphraseWrapKey: salt must be ${PASSPHRASE_SALT_BYTES} bytes`,
    );
  }
  if (iterations !== PBKDF2_ITERATIONS) {
    throw new TypeError(
      `derivePassphraseWrapKey: iterations must equal the pinned ${PBKDF2_ITERATIONS}`,
    );
  }
  const base = await crypto.subtle.importKey(
    "raw",
    utf8(passphrase),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const ikm = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: PBKDF2_HASH, salt, iterations },
    base,
    256,
  );
  const hk = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: utf8(WRAP_INFO.passphrase) },
    hk,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function wrapPrivateJwk(privateJwk, wrapKey, meta) {
  const iv = randomBytes(WRAP_IV_BYTES);
  const metaOut = {
    v: WRAP_VERSION,
    kind: meta.kind,
    kdf: meta.kdf,
    salt: b64u(meta.salt),
    iterations: meta.iterations ?? null,
    info: meta.info,
  };
  const ct = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: blobAad(metaOut),
      tagLength: 128,
    },
    wrapKey,
    canonicalBytes(privateJwk),
  );
  return { ...metaOut, iv: b64u(iv), ct: b64u(new Uint8Array(ct)) };
}

/** PRF wrap (primary path). prfSalt is public and stored in the registry. */
export async function wrapApprovalKeyWithPrf(privateJwk, prfOutput, prfSalt) {
  const wrapKey = await derivePrfWrapKey(prfOutput, prfSalt);
  return wrapPrivateJwk(privateJwk, wrapKey, {
    kind: "prf",
    kdf: "HKDF-SHA-256",
    salt: prfSalt,
    info: WRAP_INFO.prf,
  });
}

/** Passphrase wrap (recovery-only path). salt is public, iterations pinned. */
export async function wrapApprovalKeyWithPassphrase(
  privateJwk,
  passphrase,
  passphraseSalt,
  iterations = PBKDF2_ITERATIONS,
) {
  const wrapKey = await derivePassphraseWrapKey(passphrase, passphraseSalt, iterations);
  return wrapPrivateJwk(privateJwk, wrapKey, {
    kind: "passphrase",
    kdf: "PBKDF2-SHA-256+HKDF-SHA-256",
    salt: passphraseSalt,
    iterations,
    info: WRAP_INFO.passphrase,
  });
}

function assertBlobShape(blob, expectedKind) {
  if (!blob || typeof blob !== "object") throw new TypeError("wrap blob missing");
  if (blob.v !== WRAP_VERSION) throw new TypeError("wrap blob version mismatch");
  if (blob.kind !== expectedKind) {
    throw new TypeError(`wrap blob kind mismatch: expected ${expectedKind}, got ${blob.kind}`);
  }
  if (blob.kdf !== "HKDF-SHA-256" && blob.kdf !== "PBKDF2-SHA-256+HKDF-SHA-256") {
    throw new TypeError("wrap blob kdf not recognised");
  }
  if (typeof blob.salt !== "string" || typeof blob.iv !== "string" || typeof blob.ct !== "string") {
    throw new TypeError("wrap blob missing salt/iv/ct");
  }
}

async function unwrapPrivateJwk(blob, wrapKey, expectedKind) {
  assertBlobShape(blob, expectedKind);
  const plaintext = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: unb64u(blob.iv),
      additionalData: blobAad({
        kind: blob.kind,
        kdf: blob.kdf,
        salt: blob.salt,
        iterations: blob.iterations ?? null,
        info: blob.info,
      }),
      tagLength: 128,
    },
    wrapKey,
    unb64u(blob.ct),
  );
  const jwk = JSON.parse(new TextDecoder().decode(new Uint8Array(plaintext)));
  if (!jwk || jwk.kty !== "RSA" || typeof jwk.d !== "string") {
    throw new TypeError("unwrap: plaintext is not an RSA private JWK");
  }
  return jwk;
}

async function importPrivateJwk(privateJwk) {
  return crypto.subtle.importKey(
    "jwk",
    privateJwk,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["decrypt"],
  );
}

/** Unwrap the approval private key via PRF (primary). Returns a non-extractable CryptoKey. */
export async function unwrapApprovalKeyWithPrf(blob, prfOutput) {
  assertBlobShape(blob, "prf");
  if (blob.info !== WRAP_INFO.prf) throw new TypeError("prf blob info mismatch");
  const salt = unb64u(blob.salt);
  const wrapKey = await derivePrfWrapKey(prfOutput, salt);
  const jwk = await unwrapPrivateJwk(blob, wrapKey, "prf");
  return importPrivateJwk(jwk);
}

/** Unwrap the approval private key via the recovery passphrase (fallback). */
export async function unwrapApprovalKeyWithPassphrase(blob, passphrase) {
  assertBlobShape(blob, "passphrase");
  if (blob.info !== WRAP_INFO.passphrase) throw new TypeError("passphrase blob info mismatch");
  if (blob.iterations !== PBKDF2_ITERATIONS) {
    throw new TypeError("passphrase blob iterations do not match the pinned constant");
  }
  const salt = unb64u(blob.salt);
  const wrapKey = await derivePassphraseWrapKey(passphrase, salt, blob.iterations);
  const jwk = await unwrapPrivateJwk(blob, wrapKey, "passphrase");
  return importPrivateJwk(jwk);
}
