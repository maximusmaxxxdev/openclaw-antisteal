// Gates G5 and G6: no plaintext leakage, no secret leakage, page source audit,
// loopback-only server, CSP, and registry/registration-card hygiene.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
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
import { buildBinding, createSimulatedPasskey, simulateAssertion } from "../src/assertion.mjs";
import { scanForSecrets, registerCard } from "../agent/register.mjs";
import { createCard } from "../agent/create-card.mjs";
import { verifyAndRun } from "../agent/verify-and-run-dummy.mjs";
import { createServer } from "../server/server.mjs";
import { b64u, randomBytes } from "../src/canonical.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..");
const ACTION = fs
  .readFileSync(path.join(REPO, "demo", "dummy-action.txt"), "utf8")
  .replace(/\r?\n$/, "");
const DUMMY_TOKEN = "WORKSHOP-WONDERS-DUMMY-ACTION";
const MARKUP = "<img src=x onerror=";

let stateDir;
let kp;
let authenticator;
let passphrase;
let regCard;
let prfOutput;

function walk(dir) {
  const out = [];
  for (const name of fs.readdirSync(dir)) {
    const p = path.join(dir, name);
    const st = fs.statSync(p);
    if (st.isDirectory()) out.push(...walk(p));
    else out.push(p);
  }
  return out;
}

before(async () => {
  stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "eac-hygiene-"));
  kp = await generateApprovalKeypair();
  const fingerprint = await keyFingerprint(kp.publicJwk);
  authenticator = await createSimulatedPasskey({ rpId: "localhost" });
  passphrase = randomBytes(18).toString("base64url"); // throwaway, memory only
  prfOutput = randomBytes(32);
  const prfSalt = randomBytes(32);
  const passSalt = randomBytes(16);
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
  const card = await createCard({ stateDir, actionText: ACTION });
  const approvalKey = await unwrapApprovalKeyWithPrf(regCard.wrapped.prf, prfOutput);
  const plain = await decryptCard(card.envelope, approvalKey);
  assert.equal(plain.exact_action, ACTION);
  const binding = buildBinding({
    cardId: card.card_id,
    envelopeSha256: envelopeSha256B64u(card.envelope),
    decision: "approve",
    expiresAt: card.expires_at,
    nonce: card.nonce,
    challenge: card.challenge,
  });
  const reply = await simulateAssertion({ authenticator, binding, origin: "http://localhost" });
  fs.mkdirSync(path.join(stateDir, "replies"), { recursive: true });
  fs.writeFileSync(path.join(stateDir, "replies", `${card.card_id}.json`), JSON.stringify(reply, null, 2));
  const res = await verifyAndRun({ stateDir, cardId: card.card_id, reply });
  assert.equal(res.ok, true, res.reason);
});

test("G5: dummy-action plaintext absent from every state artifact", () => {
  const files = walk(stateDir);
  assert.ok(files.length >= 4, `expected state artifacts, found ${files.length}`);
  for (const file of files) {
    const text = fs.readFileSync(file, "utf8");
    assert.equal(text.includes(DUMMY_TOKEN), false, `plaintext action leaked into ${file}`);
    assert.equal(text.includes(MARKUP), false, `markup fragment leaked into ${file}`);
    assert.equal(text.includes("<script>alert"), false, `script fragment leaked into ${file}`);
  }
});

test("G5/G6: throwaway test passphrase never appears in any state artifact", () => {
  for (const file of walk(stateDir)) {
    const text = fs.readFileSync(file, "utf8");
    assert.equal(text.includes(passphrase), false, `passphrase leaked into ${file}`);
  }
});

test("G6: registry and registration card carry public + wrapped material only", () => {
  for (const name of ["registry.json", "registration-card.json"]) {
    const record = JSON.parse(fs.readFileSync(path.join(stateDir, name), "utf8"));
    scanForSecrets(record);
    const text = JSON.stringify(record);
    for (const priv of ['"d":', '"p":', '"q":', '"dp":', '"dq":', '"qi":']) {
      assert.equal(text.includes(priv), false, `${name} carries private param ${priv}`);
    }
    assert.equal(record.prf_status, "ok");
    assert.ok(record.wrapped.prf.ct && record.wrapped.passphrase.ct);
    assert.equal(record.wrapped.prf.kind, "prf");
    assert.equal(record.wrapped.passphrase.kind, "passphrase");
  }
  const regCardFile = JSON.parse(fs.readFileSync(path.join(stateDir, "registration-card.json"), "utf8"));
  assert.equal(regCardFile.proof.status, "pending");
});

test("G5: demo dummy action carries inert markup text and fits the cap", () => {
  assert.ok(ACTION.includes(DUMMY_TOKEN));
  assert.ok(ACTION.includes(MARKUP));
  assert.ok(ACTION.includes("<script>alert('inert')</script>"));
  assert.ok(ACTION.length <= 2000);
});

test("G5/G6: phone page source audit (no storage, no innerHTML, no external refs)", () => {
  const html = fs.readFileSync(path.join(REPO, "phone", "index.html"), "utf8");
  const forbidden = [
    [/localStorage/, "localStorage"],
    [/sessionStorage/, "sessionStorage"],
    [/indexedDB/, "indexedDB"],
    [/document\.cookie/, "document.cookie"],
    [/innerHTML/, "innerHTML"],
    [/outerHTML/, "outerHTML"],
    [/insertAdjacentHTML/, "insertAdjacentHTML"],
    [/\beval\s*\(/, "eval("],
    [/new\s+Function/, "new Function"],
    [/<script[^>]*\bsrc\s*=/i, "external script src"],
    [/<img[^>]*\bsrc\s*=/i, "img src"],
    [/https?:\/\//i, "absolute URL"],
    [/url\s*\(/i, "css url()"],
    [/^\s*import\s/m, "ES import"],
  ];
  for (const [re, label] of forbidden) {
    assert.equal(re.test(html), false, `phone page contains forbidden ${label}`);
  }
  // every fetch() goes to a same-origin path
  const fetches = [...html.matchAll(/fetch\(\s*"([^"]*)"/g)].map((m) => m[1]);
  assert.ok(fetches.length >= 3, `expected fetch calls, found ${fetches.length}`);
  for (const target of fetches) {
    assert.ok(target.startsWith("/"), `fetch target is not same-origin path: ${target}`);
  }
  // <link> tags are allowed ONLY for the same-origin PWA assets
  // (manifest + apple-touch-icon); every other href stays forbidden
  // by the absolute-URL check above.
  const linkTags = [...html.matchAll(/<link[^>]*>/g)].map((m) => m[0]);
  const allowedHrefs = new Set(["/manifest.webmanifest", "/apple-touch-icon.png"]);
  assert.ok(linkTags.length >= 2, "expected manifest + apple-touch-icon links");
  for (const tag of linkTags) {
    const href = (tag.match(/href="([^"]*)"/) || [])[1];
    assert.ok(allowedHrefs.has(href), `unexpected <link> href: ${tag}`);
  }
  assert.ok(html.includes("textContent"), "page must render with textContent");
  assert.ok(/userVerification:\s*"required"/.test(html), "assertions require user verification");
  assert.ok(html.includes(PBKDF2_ITERATIONS), "page pins the PBKDF2 iteration count");
  assert.ok(html.includes("recovery only"), "passphrase path labelled recovery-only");
});

test("G6: server binds loopback only, sets CSP, serves public material", async () => {
  const server = createServer({ stateDir });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;
  try {
    assert.equal(server.address().address, "127.0.0.1");

    const page = await fetch(`${base}/`);
    assert.equal(page.status, 200);
    const csp = page.headers.get("content-security-policy") || "";
    assert.ok(csp.includes("connect-src 'self'"), csp);
    assert.ok(csp.includes("default-src 'none'"), csp);
    assert.ok(csp.includes("script-src 'unsafe-inline'"), csp);

    const reg = await fetch(`${base}/registry`);
    assert.equal(reg.status, 200);
    const regJson = await reg.json();
    scanForSecrets(regJson);
    assert.equal(JSON.stringify(regJson).includes(passphrase), false);

    const card = await createCard({ stateDir, actionText: ACTION });
    const postCard = await fetch(`${base}/cards`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(card),
    });
    assert.equal(postCard.status, 200);
    const gotCard = await fetch(`${base}/cards/${card.card_id}`);
    assert.equal(gotCard.status, 200);
    assert.equal((await gotCard.text()).includes(DUMMY_TOKEN), false);

    // a card whose envelope hash does not match is rejected
    const badCard = { ...card, card_id: "11111111-1111-4111-8111-111111111111", envelope_sha256: b64u(randomBytes(32)) };
    const badRes = await fetch(`${base}/cards`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(badCard),
    });
    assert.equal(badRes.status, 400);

    // replies: store + fetch
    const binding = buildBinding({
      cardId: card.card_id,
      envelopeSha256: card.envelope_sha256,
      decision: "approve",
      expiresAt: card.expires_at,
      nonce: card.nonce,
      challenge: card.challenge,
    });
    const reply = await simulateAssertion({ authenticator, binding, origin: "http://localhost" });
    const postReply = await fetch(`${base}/replies`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ card_id: card.card_id, reply }),
    });
    assert.equal(postReply.status, 200);
    const gotReply = await fetch(`${base}/replies/${card.card_id}`);
    assert.equal(gotReply.status, 200);

    // body size cap
    const huge = "x".repeat(70 * 1024);
    const tooBig = await fetch(`${base}/cards`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: huge,
    });
    assert.equal(tooBig.status, 413);

    // unknown route + bad id
    assert.equal((await fetch(`${base}/nope`)).status, 404);
    assert.equal((await fetch(`${base}/cards/..%2Fregistry`)).status, 400);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test(".gitignore excludes runtime state and private test material", () => {
  const gi = fs.readFileSync(path.join(REPO, ".gitignore"), "utf8");
  assert.ok(gi.includes("state/"));
  assert.ok(gi.includes("*.private.jwk.json"));
});
