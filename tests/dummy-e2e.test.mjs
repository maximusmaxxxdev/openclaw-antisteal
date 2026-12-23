// Gate G2 (full dummy loop, Node) and G3 (forged/expired/tampered variants).
// The simulated phone uses src/unwrap.mjs + src/envelope.mjs + a simulated
// passkey; the real phone replaces the simulator at G1/G7.
import { test, before } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  PBKDF2_ITERATIONS,
  generateApprovalKeypair,
  keyFingerprint,
  unwrapApprovalKeyWithPrf,
  wrapApprovalKeyWithPassphrase,
  wrapApprovalKeyWithPrf,
} from "../src/unwrap.mjs";
import { decryptCard, envelopeSha256B64u } from "../src/envelope.mjs";
import {
  buildBinding,
  createSimulatedPasskey,
  simulateAssertion,
} from "../src/assertion.mjs";
import { scanForSecrets, registerCard, recordProof, stateDirFromEnv } from "../agent/register.mjs";
import { createCard } from "../agent/create-card.mjs";
import { verifyAndRun } from "../agent/verify-and-run-dummy.mjs";
import { b64u, randomBytes } from "../src/canonical.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..");
const ACTION = fs
  .readFileSync(path.join(REPO, "demo", "dummy-action.txt"), "utf8")
  .replace(/\r?\n$/, "");

let kp;
let fingerprint;
let authenticator;
let passphrase;
let regCard;
let prfOutput;

function newStateDir(tag) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `eac-e2e-${tag}-`));
}

function readMarker(stateDir) {
  const file = path.join(stateDir, "dummy-executed.txt");
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, "utf8").split("\n").filter(Boolean);
}

async function phoneUnwrapAndSign({ card, decision = "approve", signer = authenticator }) {
  const approvalKey = await unwrapApprovalKeyWithPrf(regCard.wrapped.prf, prfOutput);
  const plain = await decryptCard(card.envelope, approvalKey);
  assert.equal(plain.exact_action, ACTION);
  const binding = buildBinding({
    cardId: card.card_id,
    envelopeSha256: envelopeSha256B64u(card.envelope),
    decision,
    expiresAt: card.expires_at,
    nonce: card.nonce,
    challenge: card.challenge,
  });
  return simulateAssertion({ authenticator: signer, binding, origin: "http://localhost" });
}

before(async () => {
  kp = await generateApprovalKeypair();
  fingerprint = await keyFingerprint(kp.publicJwk);
  authenticator = await createSimulatedPasskey({ rpId: "localhost" });
  passphrase = randomBytes(18).toString("base64url"); // throwaway, in memory only
  prfOutput = randomBytes(32);
  const prfSalt = randomBytes(32);
  const passSalt = randomBytes(16);
  const prfBlob = await wrapApprovalKeyWithPrf(kp.privateJwk, prfOutput, prfSalt);
  const passBlob = await wrapApprovalKeyWithPassphrase(kp.privateJwk, passphrase, passSalt);
  regCard = {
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
    wrapped: { prf: prfBlob, passphrase: passBlob },
    prf_status: "ok",
    prf_salt: b64u(prfSalt),
    passphrase_salt: b64u(passSalt),
    passphrase_iterations: PBKDF2_ITERATIONS,
  };
});

test("G2: register -> dummy card -> PRF unwrap -> decrypt -> approve -> verify -> marker once", async () => {
  const stateDir = newStateDir("g2");
  const registry = await registerCard({ stateDir, card: regCard });
  assert.equal(registry.fingerprint, fingerprint);
  assert.equal(registry.prf_status, "ok");
  scanForSecrets(JSON.parse(fs.readFileSync(path.join(stateDir, "registry.json"), "utf8")));

  const card = await createCard({ stateDir, actionText: ACTION });
  const cardFile = JSON.parse(fs.readFileSync(path.join(stateDir, "cards", `${card.card_id}.json`), "utf8"));
  assert.equal(cardFile.card_id, card.card_id);

  const reply = await phoneUnwrapAndSign({ card });
  const res = await verifyAndRun({ stateDir, cardId: card.card_id, reply });
  assert.equal(res.ok, true, res.reason);

  const lines = readMarker(stateDir);
  assert.equal(lines.length, 1);
  assert.match(lines[0], new RegExp(`card_id=${card.card_id}`));
  assert.match(lines[0], /action_sha256=[0-9a-f]{64}/);
  assert.match(lines[0], /unwrap_path=simulated-prf/);

  // registration-card proof (card one) recorded
  const proof = recordProof({ stateDir, cardId: card.card_id, result: "ok" });
  assert.equal(proof.status, "ok");

  // second submission of the same reply is refused (nonce consumed), no new marker line
  const replay = await verifyAndRun({ stateDir, cardId: card.card_id, reply });
  assert.equal(replay.ok, false);
  assert.equal(replay.reason, "nonce_consumed");
  assert.equal(readMarker(stateDir).length, 1);

  // ledger records the consumed nonce once and the refusal
  const ledger = fs
    .readFileSync(path.join(stateDir, "ledger.jsonl"), "utf8")
    .trim()
    .split("\n")
    .map((l) => JSON.parse(l));
  assert.equal(ledger.filter((e) => e.type === "consumed").length, 1);
  assert.equal(ledger.filter((e) => e.type === "consumed")[0].nonce, card.nonce);
  assert.ok(ledger.some((e) => e.type === "refused" && e.reason === "nonce_consumed"));
});

test("G2: refuse decision leaves no marker", async () => {
  const stateDir = newStateDir("refuse");
  await registerCard({ stateDir, card: regCard });
  const card = await createCard({ stateDir, actionText: ACTION });
  const reply = await phoneUnwrapAndSign({ card, decision: "refuse" });
  const res = await verifyAndRun({ stateDir, cardId: card.card_id, reply });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "decision_not_approve");
  assert.equal(readMarker(stateDir).length, 0);
});

test("G3a: forged-key assertion leaves no marker", async () => {
  const stateDir = newStateDir("forged");
  await registerCard({ stateDir, card: regCard });
  const card = await createCard({ stateDir, actionText: ACTION });
  const attacker = await createSimulatedPasskey({ rpId: "localhost" });
  attacker.credentialId = authenticator.credentialId; // impersonate registered id
  const reply = await phoneUnwrapAndSign({ card, signer: attacker });
  const res = await verifyAndRun({ stateDir, cardId: card.card_id, reply });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "bad_signature");
  assert.equal(readMarker(stateDir).length, 0);
});

test("G3b: assertion for another card replayed against this card leaves no marker", async () => {
  const stateDir = newStateDir("crosscard");
  await registerCard({ stateDir, card: regCard });
  const cardA = await createCard({ stateDir, actionText: ACTION });
  const cardB = await createCard({ stateDir, actionText: ACTION });
  const replyA = await phoneUnwrapAndSign({ card: cardA });
  const res = await verifyAndRun({ stateDir, cardId: cardB.card_id, reply: replyA });
  assert.equal(res.ok, false);
  assert.ok(["envelope_hash_mismatch", "challenge_mismatch"].includes(res.reason), res.reason);
  assert.equal(readMarker(stateDir).length, 0);
});

test("G3c: expired card leaves no marker", async () => {
  const stateDir = newStateDir("expired");
  await registerCard({ stateDir, card: regCard });
  const card = await createCard({ stateDir, actionText: ACTION, ttlMs: -1000 });
  const reply = await phoneUnwrapAndSign({ card });
  const res = await verifyAndRun({ stateDir, cardId: card.card_id, reply });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "expired");
  assert.equal(readMarker(stateDir).length, 0);
});

test("G4: tampered stored envelope leaves no marker", async () => {
  const stateDir = newStateDir("tampered");
  await registerCard({ stateDir, card: regCard });
  const card = await createCard({ stateDir, actionText: ACTION });
  const reply = await phoneUnwrapAndSign({ card });
  // flip a bit in the stored ciphertext after the reply was produced
  const file = path.join(stateDir, "cards", `${card.card_id}.json`);
  const stored = JSON.parse(fs.readFileSync(file, "utf8"));
  const ct = Buffer.from(stored.envelope.ciphertext, "base64url");
  ct[0] ^= 0x01;
  stored.envelope.ciphertext = ct.toString("base64url");
  fs.writeFileSync(file, JSON.stringify(stored, null, 2));
  const res = await verifyAndRun({ stateDir, cardId: card.card_id, reply });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "envelope_hash_mismatch");
  assert.equal(readMarker(stateDir).length, 0);
});

test("G6: registration rejects private JWK params and secret-looking fields", async () => {
  const stateDir = newStateDir("reject");
  const withD = structuredClone(regCard);
  withD.approval_public_jwk.d = "private-material";
  await assert.rejects(() => registerCard({ stateDir, card: withD }), /private key parameter 'd'/);

  const withP = structuredClone(regCard);
  withP.passkey.public_key_spki = withP.passkey.public_key_spki;
  withP.approval_public_jwk.p = "prime";
  await assert.rejects(() => registerCard({ stateDir, card: withP }), /private key parameter 'p'/);

  const withPass = structuredClone(regCard);
  withPass.passphrase = "hunter2-not-a-real-passphrase";
  await assert.rejects(() => registerCard({ stateDir, card: withPass }), /secret-like field 'passphrase'/);

  const badFp = structuredClone(regCard);
  badFp.fingerprint = b64u(randomBytes(32));
  await assert.rejects(() => registerCard({ stateDir, card: badFp }), /fingerprint does not match/);

  const badUv = structuredClone(regCard);
  badUv.passkey.user_verification = "discouraged";
  await assert.rejects(() => registerCard({ stateDir, card: badUv }), /user_verification/);

  const badIter = structuredClone(regCard);
  badIter.passphrase_iterations = 1000;
  await assert.rejects(() => registerCard({ stateDir, card: badIter }), /passphrase_iterations/);
});

test("CLI: create-card refuses an over-cap action (exit 1, no truncation)", () => {
  const stateDir = newStateDir("cap");
  const r = spawnSync(
    process.execPath,
    [path.join(REPO, "agent/create-card.mjs"), "--state-dir", stateDir, "--action", "x".repeat(2001)],
    { encoding: "utf8" },
  );
  assert.equal(r.status, 1);
  assert.match(r.stderr, /REFUSED: action is 2001 characters; cap is 2000/);
});

test("CLI: register, create-card and verify-and-run-dummy work end to end", async () => {
  const stateDir = newStateDir("cli");
  const cardPath = path.join(stateDir, "registration-input.json");
  fs.writeFileSync(cardPath, JSON.stringify(regCard));

  const reg = spawnSync(
    process.execPath,
    [path.join(REPO, "agent/register.mjs"), "--card", cardPath, "--state-dir", stateDir],
    { encoding: "utf8", env: { ...process.env, EAC_STATE_DIR: stateDir } },
  );
  assert.equal(reg.status, 0, reg.stderr);
  assert.equal(JSON.parse(reg.stdout).ok, true);

  const created = spawnSync(
    process.execPath,
    [path.join(REPO, "agent/create-card.mjs"), "--action-file", path.join(REPO, "demo/dummy-action.txt"), "--state-dir", stateDir],
    { encoding: "utf8" },
  );
  assert.equal(created.status, 0, created.stderr);
  const cardId = JSON.parse(created.stdout).card_id;
  assert.match(cardId, /^[0-9a-f-]{36}$/);

  const card = JSON.parse(fs.readFileSync(path.join(stateDir, "cards", `${cardId}.json`), "utf8"));
  const reply = await phoneUnwrapAndSign({ card });
  fs.mkdirSync(path.join(stateDir, "replies"), { recursive: true });
  fs.writeFileSync(path.join(stateDir, "replies", `${cardId}.json`), JSON.stringify(reply, null, 2));

  const run = spawnSync(
    process.execPath,
    [path.join(REPO, "agent/verify-and-run-dummy.mjs"), "--card-id", cardId, "--state-dir", stateDir],
    { encoding: "utf8" },
  );
  assert.equal(run.status, 0, run.stderr + run.stdout);
  assert.match(run.stdout, /^EXECUTED card_id=/);

  const replay = spawnSync(
    process.execPath,
    [path.join(REPO, "agent/verify-and-run-dummy.mjs"), "--card-id", cardId, "--state-dir", stateDir],
    { encoding: "utf8" },
  );
  assert.equal(replay.status, 1);
  assert.match(replay.stdout, /^REFUSED: nonce_consumed/);
});

test("stateDirFromEnv honours EAC_STATE_DIR override", () => {
  const prev = process.env.EAC_STATE_DIR;
  process.env.EAC_STATE_DIR = "/tmp/eac-override-check";
  try {
    assert.equal(stateDirFromEnv(), "/tmp/eac-override-check");
    assert.equal(stateDirFromEnv("/tmp/eac-explicit"), "/tmp/eac-explicit");
  } finally {
    if (prev === undefined) delete process.env.EAC_STATE_DIR;
    else process.env.EAC_STATE_DIR = prev;
  }
});
