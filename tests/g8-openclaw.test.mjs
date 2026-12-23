// Gate G8: OpenClaw skill-wrapper gate (dummy only).
//
// Spawns agent/gated-dummy-tool.mjs as a child process against a temp state dir
// with a simulated phone (the dummy-e2e pattern). Proves the wrapper blocks
// until a valid signed approve arrives, and that forged, tampered and absent
// replies leave the dummy tool unrun.
import { test, before } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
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
import { registerCard } from "../agent/register.mjs";
import { b64u, randomBytes } from "../src/canonical.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..");
const TOOL = path.join(REPO, "agent", "gated-dummy-tool.mjs");
const ACTION = fs
  .readFileSync(path.join(REPO, "demo", "dummy-action.txt"), "utf8")
  .replace(/\r?\n$/, "");

let kp;
let fingerprint;
let authenticator;
let regCard;
let prfOutput;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function newStateDir(tag) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `eac-g8-${tag}-`));
}

function readMarker(stateDir) {
  const file = path.join(stateDir, "dummy-executed.txt");
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, "utf8").split("\n").filter(Boolean);
}

async function setupRegistered(tag) {
  const stateDir = newStateDir(tag);
  await registerCard({ stateDir, card: regCard });
  return stateDir;
}

/** Simulated phone: unwrap, decrypt, sign the decision binding. */
async function signCard(card, { decision = "approve", signer = authenticator } = {}) {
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

function spawnTool(stateDir, extra = []) {
  const child = spawn(
    process.execPath,
    [TOOL, "--state-dir", stateDir, ...extra],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  const out = { stdout: "", stderr: "" };
  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  child.stdout.on("data", (d) => {
    out.stdout += d;
  });
  child.stderr.on("data", (d) => {
    out.stderr += d;
  });
  return { child, out };
}

function waitExit(child) {
  return new Promise((resolve) => {
    if (child.exitCode !== null || child.signalCode !== null) {
      resolve({ code: child.exitCode, signal: child.signalCode });
      return;
    }
    child.once("close", (code, signal) => resolve({ code, signal }));
  });
}

async function waitForMatch(getText, re, timeoutMs, describe) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const m = re.exec(getText());
    if (m) return m;
    if (Date.now() >= deadline) {
      throw new Error(`timed out waiting for ${describe}; output was:\n${getText()}`);
    }
    await sleep(25);
  }
}

async function waitForFile(file, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (!fs.existsSync(file)) {
    if (Date.now() >= deadline) throw new Error(`timed out waiting for ${file}`);
    await sleep(25);
  }
}

async function deliverReply(stateDir, cardId, reply) {
  fs.mkdirSync(path.join(stateDir, "replies"), { recursive: true });
  const file = path.join(stateDir, "replies", `${cardId}.json`);
  fs.writeFileSync(file, JSON.stringify(reply, null, 2));
  return file;
}

before(async () => {
  kp = await generateApprovalKeypair();
  fingerprint = await keyFingerprint(kp.publicJwk);
  authenticator = await createSimulatedPasskey({ rpId: "localhost" });
  const passphrase = randomBytes(18).toString("base64url"); // throwaway, in memory only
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

test("G8a: blocks until a valid signed approve, then executes exactly once", async () => {
  const stateDir = await setupRegistered("blocks");
  const { child, out } = spawnTool(stateDir, ["--timeout-seconds", "10", "--poll-ms", "50"]);
  try {
    const m = await waitForMatch(
      () => out.stdout,
      /^BLOCKED card_id=([0-9a-f-]{36}) expires_at=(\S+)$/m,
      5000,
      "BLOCKED line",
    );
    const cardId = m[1];
    const cardFile = path.join(stateDir, "cards", `${cardId}.json`);
    await waitForFile(cardFile, 2000);

    // Still blocked, nothing run yet.
    await sleep(200);
    assert.equal(child.exitCode, null, `tool exited before approval:\n${out.stdout}${out.stderr}`);
    assert.equal(readMarker(stateDir).length, 0, "marker must not exist before approval");

    const card = JSON.parse(fs.readFileSync(cardFile, "utf8"));
    const reply = await signCard(card);
    await deliverReply(stateDir, cardId, reply);

    const { code } = await waitExit(child);
    assert.equal(code, 0, out.stdout + out.stderr);
    assert.match(out.stdout, /^EXECUTED card_id=/m);

    const lines = readMarker(stateDir);
    assert.equal(lines.length, 1, "marker must be written exactly once");
    assert.match(lines[0], new RegExp(`card_id=${cardId}`));
  } finally {
    if (child.exitCode === null) child.kill("SIGKILL");
  }
});

test("G8b: forged reply (attacker key impersonating the credential id) leaves the tool unrun", async () => {
  const stateDir = await setupRegistered("forged");
  const { child, out } = spawnTool(stateDir, ["--timeout-seconds", "10", "--poll-ms", "50"]);
  try {
    const m = await waitForMatch(
      () => out.stdout,
      /^BLOCKED card_id=([0-9a-f-]{36}) expires_at=/m,
      5000,
      "BLOCKED line",
    );
    const cardId = m[1];
    const card = JSON.parse(
      fs.readFileSync(path.join(stateDir, "cards", `${cardId}.json`), "utf8"),
    );

    const attacker = await createSimulatedPasskey({ rpId: "localhost" });
    attacker.credentialId = authenticator.credentialId; // impersonate registered id
    const reply = await signCard(card, { signer: attacker });
    await deliverReply(stateDir, cardId, reply);

    const { code } = await waitExit(child);
    assert.equal(code, 1, out.stdout + out.stderr);
    assert.match(out.stdout, /^REFUSED: /m);
    assert.match(out.stdout, /REFUSED: bad_signature/);
    assert.equal(readMarker(stateDir).length, 0);
  } finally {
    if (child.exitCode === null) child.kill("SIGKILL");
  }
});

test("G8c: tampered stored envelope leaves the tool unrun", async () => {
  const stateDir = await setupRegistered("tampered");
  const { child, out } = spawnTool(stateDir, ["--timeout-seconds", "10", "--poll-ms", "50"]);
  try {
    const m = await waitForMatch(
      () => out.stdout,
      /^BLOCKED card_id=([0-9a-f-]{36}) expires_at=/m,
      5000,
      "BLOCKED line",
    );
    const cardId = m[1];
    const cardFile = path.join(stateDir, "cards", `${cardId}.json`);
    const card = JSON.parse(fs.readFileSync(cardFile, "utf8"));
    const reply = await signCard(card); // valid for the untampered envelope

    // Flip one bit in the stored ciphertext after the reply was produced.
    const stored = JSON.parse(fs.readFileSync(cardFile, "utf8"));
    const ct = Buffer.from(stored.envelope.ciphertext, "base64url");
    ct[0] ^= 0x01;
    stored.envelope.ciphertext = ct.toString("base64url");
    fs.writeFileSync(cardFile, JSON.stringify(stored, null, 2));

    await deliverReply(stateDir, cardId, reply);

    const { code } = await waitExit(child);
    assert.equal(code, 1, out.stdout + out.stderr);
    assert.match(out.stdout, /REFUSED: envelope_hash_mismatch/);
    assert.equal(readMarker(stateDir).length, 0);
  } finally {
    if (child.exitCode === null) child.kill("SIGKILL");
  }
});

test("G8e: skill launcher forwards to the gated tool and fails closed on timeout", async () => {
  const stateDir = await setupRegistered("launcher");
  const launcher = path.join(
    REPO,
    "skill",
    "encrypted-approval-cards",
    "scripts",
    "gated-dummy.mjs",
  );
  const env = { ...process.env };
  delete env.EAC_REPO;
  const child = spawn(
    process.execPath,
    [launcher, "--state-dir", stateDir, "--timeout-seconds", "1", "--poll-ms", "50"],
    { stdio: ["ignore", "pipe", "pipe"], env },
  );
  const out = { stdout: "", stderr: "" };
  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  child.stdout.on("data", (d) => {
    out.stdout += d;
  });
  child.stderr.on("data", (d) => {
    out.stderr += d;
  });
  try {
    await waitForMatch(
      () => out.stdout,
      /^BLOCKED card_id=([0-9a-f-]{36}) expires_at=/m,
      5000,
      "BLOCKED line via the skill launcher",
    );
    const { code } = await waitExit(child);
    assert.equal(code, 1, out.stdout + out.stderr);
    assert.match(out.stdout, /REFUSED: timeout_awaiting_approve/);
    assert.equal(readMarker(stateDir).length, 0);
  } finally {
    if (child.exitCode === null) child.kill("SIGKILL");
  }
});

test("G8f: partially written reply keeps polling, then refuses as unparseable_reply", async () => {
  const stateDir = await setupRegistered("partial");
  const { child, out } = spawnTool(stateDir, ["--timeout-seconds", "1", "--poll-ms", "50"]);
  try {
    const m = await waitForMatch(
      () => out.stdout,
      /^BLOCKED card_id=([0-9a-f-]{36}) expires_at=/m,
      5000,
      "BLOCKED line",
    );
    fs.mkdirSync(path.join(stateDir, "replies"), { recursive: true });
    fs.writeFileSync(
      path.join(stateDir, "replies", `${m[1]}.json`),
      '{"binding": {"card_id": "' + m[1] + '"',
    );
    const { code } = await waitExit(child);
    assert.equal(code, 1, out.stdout + out.stderr);
    assert.match(out.stdout, /REFUSED: unparseable_reply/);
    assert.equal(readMarker(stateDir).length, 0);
  } finally {
    if (child.exitCode === null) child.kill("SIGKILL");
  }
});

test("G8d: timeout with no reply fails closed", async () => {
  const stateDir = await setupRegistered("timeout");
  const { child, out } = spawnTool(stateDir, ["--timeout-seconds", "1", "--poll-ms", "50"]);
  try {
    const m = await waitForMatch(
      () => out.stdout,
      /^BLOCKED card_id=([0-9a-f-]{36}) expires_at=/m,
      5000,
      "BLOCKED line",
    );
    const cardId = m[1];
    const { code } = await waitExit(child);
    assert.equal(code, 1, out.stdout + out.stderr);
    assert.match(out.stdout, /REFUSED: timeout_awaiting_approve/);
    assert.equal(readMarker(stateDir).length, 0);
    assert.ok(fs.existsSync(path.join(stateDir, "cards", `${cardId}.json`)));
  } finally {
    if (child.exitCode === null) child.kill("SIGKILL");
  }
});
