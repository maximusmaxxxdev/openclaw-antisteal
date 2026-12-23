#!/usr/bin/env node
// Registration handler (agent side).
//
// Accepts the registration card the phone produced (card one) and writes it to
// state/registry.json + state/registration-card.json. Only public keys and
// wrapped ciphertext are accepted: any private JWK parameter (d,p,q,dp,dq,qi,
// oth,k) or any field purporting to carry a passphrase/PRF secret is rejected
// outright. The page's throwaway test passphrase never appears in the card and
// is never written to disk by this tool. The optional dummy website_login
// blob (gate G11) is ciphertext only, encrypted to the server website-login
// key in this state dir; a plaintext dummy password field is rejected by
// scanForSecrets above.
//
// Usage:
//   node agent/register.mjs --card <registration-card.json> [--state-dir DIR]
//   node agent/register.mjs --prove <card_id> --result ok|fail [--state-dir DIR]

import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { b64u, unb64u } from "../src/canonical.mjs";
import { keyFingerprint, PBKDF2_ITERATIONS, publicJwkSubset } from "../src/unwrap.mjs";
import { parseAttestationObject } from "../src/passkey.mjs";
import {
  loadOrCreateWebsiteLoginKeys,
  validateWebsiteLoginBlob,
} from "../src/website-login.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(HERE, "..");

export function stateDirFromEnv(explicit) {
  return path.resolve(explicit || process.env.EAC_STATE_DIR || path.join(REPO_ROOT, "state"));
}

const PRIVATE_JWK_FIELDS = new Set(["d", "p", "q", "dp", "dq", "qi", "oth", "k"]);
const SECRET_NAME_RE = /passphrase|password|secret|prf_output|prf_secret|pin/i;
// Public parameters that legitimately contain a secret-ish word in their name.
const PUBLIC_SECRETISH = new Set([
  "passphrase_salt",
  "passphrase_iterations",
  "passphrase_wrapped",
  "prf_wrapped",
  "prf_salt",
]);

/** Deep scan: reject private JWK parameters and string-valued secret fields. */
export function scanForSecrets(value, where = "$") {
  if (value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    value.forEach((v, i) => scanForSecrets(v, `${where}[${i}]`));
    return;
  }
  for (const [k, v] of Object.entries(value)) {
    const at = `${where}.${k}`;
    if (PRIVATE_JWK_FIELDS.has(k)) {
      throw new Error(`private key parameter '${k}' found at ${at} (only public material may register)`);
    }
    if (SECRET_NAME_RE.test(k) && typeof v === "string" && !PUBLIC_SECRETISH.has(k)) {
      throw new Error(`secret-like field '${k}' with a string value at ${at} (secrets never leave the phone)`);
    }
    scanForSecrets(v, at);
  }
}

function assertBlob(blob, kind) {
  if (!blob || typeof blob !== "object") throw new Error(`${kind} wrapped blob missing`);
  if (blob.v !== 1) throw new Error(`${kind} wrapped blob version mismatch`);
  if (blob.kind !== kind) throw new Error(`${kind} wrapped blob kind mismatch`);
  for (const f of ["kdf", "salt", "info", "iv", "ct"]) {
    if (typeof blob[f] !== "string" || blob[f].length === 0) {
      throw new Error(`${kind} wrapped blob missing ${f}`);
    }
  }
  unb64u(blob.salt);
  unb64u(blob.iv);
  unb64u(blob.ct);
}

/**
 * Validate a registration card produced by the phone page and return the
 * normalised registry record. Throws on any violation.
 */
export async function validateRegistrationCard(card, { websiteLoginFingerprint = null } = {}) {
  if (!card || typeof card !== "object" || card.v !== 1) {
    throw new Error("registration card must be an object with v:1");
  }
  scanForSecrets(card);

  const jwk = card.approval_public_jwk;
  if (!jwk || jwk.kty !== "RSA" || typeof jwk.n !== "string" || jwk.e !== "AQAB") {
    throw new Error("approval_public_jwk must be an RSA-OAEP public JWK with e=AQAB");
  }
  if (jwk.n.length < 500) {
    throw new Error("approval_public_jwk is shorter than a 3072-bit modulus (512 base64url chars)");
  }
  const fingerprint = await keyFingerprint(jwk);
  if (card.fingerprint !== fingerprint) {
    throw new Error("registration card fingerprint does not match the approval public key");
  }

  const passkey = card.passkey || {};
  if (typeof passkey.credential_id !== "string" || passkey.credential_id.length < 16) {
    throw new Error("passkey.credential_id missing");
  }
  unb64u(passkey.credential_id);
  if (passkey.user_verification !== "required") {
    throw new Error("passkey.user_verification must be 'required' (passcode path)");
  }
  if (typeof passkey.rp_id !== "string" || passkey.rp_id.length === 0) {
    throw new Error("passkey.rp_id missing");
  }
  let spki = passkey.public_key_spki;
  if (!spki && passkey.attestation_object) {
    spki = parseAttestationObject(passkey.attestation_object).publicKeySpki;
  }
  if (typeof spki !== "string" || spki.length === 0) {
    throw new Error("passkey public key missing (needs public_key_spki or attestation_object)");
  }
  unb64u(spki);

  const wrapped = card.wrapped || {};
  const prfStatus = card.prf_status;
  if (prfStatus !== "ok" && prfStatus !== "unavailable") {
    throw new Error("prf_status must be 'ok' or 'unavailable'");
  }
  if (prfStatus === "ok") {
    assertBlob(wrapped.prf, "prf");
    if (typeof card.prf_salt !== "string" || unb64u(card.prf_salt).length !== 32) {
      throw new Error("prf_salt must be 32 bytes");
    }
  } else if (wrapped.prf !== null && wrapped.prf !== undefined) {
    throw new Error("prf_status 'unavailable' must carry no prf wrapped blob");
  }
  assertBlob(wrapped.passphrase, "passphrase");
  if (wrapped.passphrase.iterations !== PBKDF2_ITERATIONS) {
    throw new Error(`passphrase wrapped blob must pin iterations=${PBKDF2_ITERATIONS}`);
  }
  if (typeof card.passphrase_salt !== "string" || unb64u(card.passphrase_salt).length !== 16) {
    throw new Error("passphrase_salt must be 16 bytes");
  }
  if (card.passphrase_iterations !== PBKDF2_ITERATIONS) {
    throw new Error("passphrase_iterations must equal the pinned constant");
  }

  // Dummy website password (gate G11): optional for backwards compatibility
  // with registrations made before this format. When present it must be the
  // ciphertext-only blob (src/website-login.mjs); scanForSecrets above has
  // already rejected any string field purporting to carry the password.
  let websiteLogin = null;
  if (card.website_login !== undefined && card.website_login !== null) {
    websiteLogin = validateWebsiteLoginBlob(card.website_login, websiteLoginFingerprint);
  }

  const publicJwk = { ...publicJwkSubset(jwk), alg: "RSA-OAEP-256", ext: true, key_ops: ["encrypt"] };
  return {
    v: 1,
    registered_at: new Date().toISOString(),
    fingerprint,
    approval_public_jwk: publicJwk,
    passkey: {
      credential_id: passkey.credential_id,
      public_key_spki: spki,
      rp_id: passkey.rp_id,
      user_verification: "required",
      alg: "ES256",
    },
    wrapped: {
      prf: prfStatus === "ok" ? wrapped.prf : null,
      passphrase: wrapped.passphrase,
    },
    prf_status: prfStatus,
    prf_salt: prfStatus === "ok" ? card.prf_salt : null,
    passphrase_salt: card.passphrase_salt,
    passphrase_iterations: PBKDF2_ITERATIONS,
    website_login: websiteLogin,
  };
}

function writeJsonAtomic(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(tmp, file);
}

export async function registerCard({ stateDir, card }) {
  let websiteLoginFingerprint = null;
  if (card && card.website_login) {
    // Pin the blob to this state dir's server website-login key. The server
    // and this CLI must share one state dir (the demo exports EAC_STATE_DIR).
    const keys = await loadOrCreateWebsiteLoginKeys(stateDir);
    websiteLoginFingerprint = keys.fingerprint;
  }
  const record = await validateRegistrationCard(card, { websiteLoginFingerprint });
  writeJsonAtomic(path.join(stateDir, "registry.json"), record);
  writeJsonAtomic(path.join(stateDir, "registration-card.json"), {
    ...record,
    proof: { card_id: null, status: "pending", recorded_at: null },
  });
  return record;
}

export function recordProof({ stateDir, cardId, result }) {
  if (result !== "ok" && result !== "fail") throw new Error("proof result must be ok or fail");
  const cardFile = path.join(stateDir, "cards", `${cardId}.json`);
  if (result === "ok" && !fs.existsSync(cardFile)) {
    throw new Error(`proof card ${cardId} not found in the card store`);
  }
  const file = path.join(stateDir, "registration-card.json");
  const record = JSON.parse(fs.readFileSync(file, "utf8"));
  record.proof = { card_id: cardId, status: result, recorded_at: new Date().toISOString() };
  writeJsonAtomic(file, record);
  return record.proof;
}

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--card") args.card = argv[++i];
    else if (a === "--prove") args.prove = argv[++i];
    else if (a === "--result") args.result = argv[++i];
    else if (a === "--state-dir") args.stateDir = argv[++i];
    else if (a === "--help" || a === "-h") args.help = true;
    else args._.push(a);
  }
  return args;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const stateDir = stateDirFromEnv(args.stateDir);
  if (args.help) {
    console.log("usage: node agent/register.mjs --card <registration-card.json> [--state-dir DIR]");
    console.log("       node agent/register.mjs --prove <card_id> --result ok|fail [--state-dir DIR]");
    return 0;
  }
  if (args.prove) {
    const proof = recordProof({ stateDir, cardId: args.prove, result: args.result || "ok" });
    console.log(JSON.stringify({ ok: true, proof }, null, 2));
    return 0;
  }
  if (!args.card) {
    console.error("REFUSED: --card <registration-card.json> is required");
    return 2;
  }
  const card = JSON.parse(fs.readFileSync(args.card, "utf8"));
  const record = await registerCard({ stateDir, card });
  console.log(
    JSON.stringify(
      {
        ok: true,
        registry: path.join(stateDir, "registry.json"),
        fingerprint: record.fingerprint,
        prf_status: record.prf_status,
        registered_at: record.registered_at,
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
      console.error(`REFUSED: ${err.message}`);
      process.exit(1);
    });
}
