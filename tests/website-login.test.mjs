// Gate G11: dummy website password creation (registration, ciphertext only)
// then gated dummy httpbin login (push card -> signed approve verified ->
// nonce consumed -> decrypt in memory -> one httpbin basic-auth login).
// Simulated phone pattern from dummy-e2e/g8; httpbin is a fake fetch here
// (no network in tests). The live httpbin + live phone proof is the G11
// device gate in PLAN.md addendum, never claimed from these tests.
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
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
import {
  buildBinding,
  createSimulatedPasskey,
  simulateAssertion,
} from "../src/assertion.mjs";
import { scanForSecrets, registerCard } from "../agent/register.mjs";
import { verifyAndRun } from "../agent/verify-and-run-dummy.mjs";
import { gatedHttpbinLogin, LOGIN_ACTION } from "../agent/gated-httpbin-login.mjs";
import { createServer } from "../server/server.mjs";
import { saveSubscriptions } from "../src/push.mjs";
import {
  assertDummyPassword,
  decryptWebsitePassword,
  encryptWebsitePassword,
  loadOrCreateWebsiteLoginKeys,
  performDummyHttpbinLogin,
} from "../src/website-login.mjs";
import { b64u, randomBytes } from "../src/canonical.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..");
const DUMMY_SITE_PASSWORD = "dummy-test-password-9173";

function newStateDir(tag) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `eac-g11-${tag}-`));
}

function walk(dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const name of fs.readdirSync(dir)) {
    const p = path.join(dir, name);
    if (fs.statSync(p).isDirectory()) out.push(...walk(p));
    else out.push(p);
  }
  return out;
}

function assertPasswordAbsentEverywhere(stateDir, extraTexts = []) {
  for (const file of walk(stateDir)) {
    const text = fs.readFileSync(file, "utf8");
    assert.equal(text.includes(DUMMY_SITE_PASSWORD), false, `dummy password leaked into ${file}`);
  }
  for (const text of extraTexts) {
    assert.equal(String(text).includes(DUMMY_SITE_PASSWORD), false, "dummy password leaked into logs/output");
    assert.equal(String(text).includes("Basic "), false, "Authorization header leaked into logs/output");
  }
}

async function setupRegistered(tag, { websiteLogin = true } = {}) {
  const stateDir = newStateDir(tag);
  const kp = await generateApprovalKeypair();
  const fingerprint = await keyFingerprint(kp.publicJwk);
  const authenticator = await createSimulatedPasskey({ rpId: "localhost" });
  const passphrase = randomBytes(18).toString("base64url");
  const prfOutput = randomBytes(32);
  const prfSalt = randomBytes(32);
  const passSalt = randomBytes(16);
  const serverKeys = await loadOrCreateWebsiteLoginKeys(stateDir);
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
  if (websiteLogin) {
    regCard.website_login = await encryptWebsitePassword({
      password: DUMMY_SITE_PASSWORD,
      recipientPublicJwk: serverKeys.public_jwk,
      recipientFingerprint: serverKeys.fingerprint,
    });
  }
  const registry = await registerCard({ stateDir, card: regCard });
  return { stateDir, regCard, registry, authenticator, prfOutput, serverKeys };
}

async function signLoginCard(setup, card, { decision = "approve", signer = null } = {}) {
  const approvalKey = await unwrapApprovalKeyWithPrf(setup.regCard.wrapped.prf, setup.prfOutput);
  const plain = await decryptCard(card.envelope, approvalKey);
  assert.equal(plain.exact_action, LOGIN_ACTION);
  const binding = buildBinding({
    cardId: card.card_id,
    envelopeSha256: envelopeSha256B64u(card.envelope),
    decision,
    expiresAt: card.expires_at,
    nonce: card.nonce,
    challenge: card.challenge,
  });
  return simulateAssertion({
    authenticator: signer || setup.authenticator,
    binding,
    origin: "http://localhost",
  });
}

/** Fake httpbin: 200 authenticated only when Basic header matches dummy creds. */
function makeFakeHttpbin({ expectedPassword = DUMMY_SITE_PASSWORD, forceStatus = null } = {}) {
  const calls = [];
  const fetchImpl = async (url, opts) => {
    calls.push({ authorization: opts?.headers?.authorization || null, method: opts?.method || null });
    if (forceStatus) return { status: forceStatus, json: async () => ({}) };
    const expected = `Basic ${Buffer.from(`dummy:${expectedPassword}`, "utf8").toString("base64")}`;
    if (opts?.headers?.authorization === expected) {
      return { status: 200, json: async () => ({ authenticated: true, user: "dummy", authorized: true }) };
    }
    return { status: 401, json: async () => ({}) };
  };
  return { fetchImpl, calls };
}

async function waitFor(getValue, timeoutMs, describe) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const v = getValue();
    if (v) return v;
    if (Date.now() >= deadline) throw new Error(`timed out waiting for ${describe}`);
    await new Promise((r) => setTimeout(r, 25));
  }
}

/** Start the gated tool, deliver a simulated-phone reply, await the result. */
async function runGatedWithReply(setup, replyForCard, { fetchImpl, serverUrl = null } = {}) {
  const logs = [];
  const promise = gatedHttpbinLogin({
    stateDir: setup.stateDir,
    timeoutMs: 10000,
    pollMs: 25,
    serverUrl,
    fetchImpl,
    log: (line) => logs.push(line),
  });
  const blocked = await waitFor(
    () => logs.map((l) => l.match(/^BLOCKED card_id=([0-9a-f-]{36}) /)).find(Boolean),
    5000,
    "BLOCKED line",
  );
  const cardId = blocked[1];
  const card = JSON.parse(fs.readFileSync(path.join(setup.stateDir, "cards", `${cardId}.json`), "utf8"));
  const reply = await replyForCard(card);
  fs.mkdirSync(path.join(setup.stateDir, "replies"), { recursive: true });
  fs.writeFileSync(path.join(setup.stateDir, "replies", `${cardId}.json`), JSON.stringify(reply, null, 2));
  const result = await promise;
  return { result, logs, cardId, card, reply };
}

test("G11 unit: encrypt/decrypt roundtrip; wrong key, tamper and bad passwords refuse", async () => {
  assert.throws(() => assertDummyPassword("short"), /at least 8/);
  assert.throws(() => assertDummyPassword("has space in it"), /no spaces/);
  assert.throws(() => assertDummyPassword("has/slash1"), /no slash/);

  const stateDir = newStateDir("unit");
  const keys = await loadOrCreateWebsiteLoginKeys(stateDir);
  const blob = await encryptWebsitePassword({
    password: DUMMY_SITE_PASSWORD,
    recipientPublicJwk: keys.public_jwk,
    recipientFingerprint: keys.fingerprint,
  });
  assert.equal(JSON.stringify(blob).includes(DUMMY_SITE_PASSWORD), false);
  assert.equal(await decryptWebsitePassword(blob, keys.private_jwk), DUMMY_SITE_PASSWORD);

  const other = await loadOrCreateWebsiteLoginKeys(newStateDir("unit-other"));
  await assert.rejects(() => decryptWebsitePassword(blob, other.private_jwk));

  const tamperedCt = structuredClone(blob);
  const ct = Buffer.from(tamperedCt.ciphertext, "base64url");
  ct[0] ^= 0x01;
  tamperedCt.ciphertext = ct.toString("base64url");
  await assert.rejects(() => decryptWebsitePassword(tamperedCt, keys.private_jwk));

  const tamperedHeader = structuredClone(blob);
  tamperedHeader.header.username = "mallory";
  tamperedHeader.username = "mallory";
  await assert.rejects(() => decryptWebsitePassword(tamperedHeader, keys.private_jwk));

  const wrongSite = structuredClone(blob);
  wrongSite.site = "https://example.test";
  wrongSite.header.site = "https://example.test";
  await assert.rejects(() => decryptWebsitePassword(wrongSite, keys.private_jwk));
});

test("G11 unit: httpbin login helper succeeds, refuses wrong creds, sanitises errors", async () => {
  const ok = makeFakeHttpbin({});
  const res = await performDummyHttpbinLogin({ password: DUMMY_SITE_PASSWORD, fetchImpl: ok.fetchImpl });
  assert.deepEqual(res, { ok: true, status: 200, authenticated: true, user: "dummy" });
  assert.equal(JSON.stringify(res).includes(DUMMY_SITE_PASSWORD), false);

  const wrong = await performDummyHttpbinLogin({
    password: "wrong-password-1",
    fetchImpl: makeFakeHttpbin({}).fetchImpl,
  });
  assert.deepEqual(wrong, { ok: false, status: 401, authenticated: false, user: null });

  await assert.rejects(
    () =>
      performDummyHttpbinLogin({
        password: DUMMY_SITE_PASSWORD,
        fetchImpl: async () => {
          throw new Error(`network exploded for ${DUMMY_SITE_PASSWORD}`);
        },
      }),
    (err) => err.message === "httpbin login request failed" && !err.message.includes(DUMMY_SITE_PASSWORD),
  );
});

test("G11 registration: ciphertext-only blob stored; plaintext and mismatched blobs rejected", async () => {
  const setup = await setupRegistered("register");
  const registryText = fs.readFileSync(path.join(setup.stateDir, "registry.json"), "utf8");
  const regCardText = fs.readFileSync(path.join(setup.stateDir, "registration-card.json"), "utf8");
  assert.equal(registryText.includes(DUMMY_SITE_PASSWORD), false);
  assert.equal(regCardText.includes(DUMMY_SITE_PASSWORD), false);
  const record = JSON.parse(registryText);
  scanForSecrets(record);
  assert.equal(record.website_login.kind, "dummy-httpbin-basic-auth");
  assert.equal(record.website_login.username, "dummy");
  assert.equal(record.website_login.recipient_fingerprint, setup.serverKeys.fingerprint);
  assert.equal(JSON.stringify(record).includes(DUMMY_SITE_PASSWORD), false);

  const withPlaintext = structuredClone(setup.regCard);
  withPlaintext.website_password = DUMMY_SITE_PASSWORD;
  await assert.rejects(
    () => registerCard({ stateDir: newStateDir("register-plain"), card: withPlaintext }),
    /secret-like field 'website_password'/,
  );

  const wrongFingerprint = structuredClone(setup.regCard);
  wrongFingerprint.website_login.recipient_fingerprint = b64u(randomBytes(32));
  wrongFingerprint.website_login.header.recipient_fingerprint =
    wrongFingerprint.website_login.recipient_fingerprint;
  await assert.rejects(
    () => registerCard({ stateDir: setup.stateDir, card: wrongFingerprint }),
    /does not match the server website login key/,
  );
});

test("G11 e2e: approved card runs the dummy login once; replay refused; no password anywhere", async () => {
  const setup = await setupRegistered("e2e");
  const fake = makeFakeHttpbin({});
  const { result, logs, cardId, reply } = await runGatedWithReply(
    setup,
    (card) => signLoginCard(setup, card),
    { fetchImpl: fake.fetchImpl },
  );
  assert.equal(result.ok, true, result.reason);
  assert.equal(fake.calls.length, 1);
  assert.equal(
    fake.calls[0].authorization,
    `Basic ${Buffer.from(`dummy:${DUMMY_SITE_PASSWORD}`, "utf8").toString("base64")}`,
  );
  const marker = path.join(setup.stateDir, "httpbin-login-executed.txt");
  const markerText = fs.readFileSync(marker, "utf8");
  assert.match(markerText, new RegExp(`card_id=${cardId}`));
  assert.match(markerText, /authenticated=true/);
  assertPasswordAbsentEverywhere(setup.stateDir, [...logs, markerText]);

  // Same signed reply again: nonce already consumed, no second login.
  const replay = await verifyAndRun({ stateDir: setup.stateDir, cardId, reply });
  assert.equal(replay.ok, false);
  assert.equal(replay.reason, "nonce_consumed");
  assert.equal(fake.calls.length, 1);
  assertPasswordAbsentEverywhere(setup.stateDir, [...logs]);
});

test("G11 e2e: forged approval never decrypts or logs in", async () => {
  const setup = await setupRegistered("forged");
  const fake = makeFakeHttpbin({});
  const { result, logs } = await runGatedWithReply(
    setup,
    async (card) => {
      const attacker = await createSimulatedPasskey({ rpId: "localhost" });
      attacker.credentialId = setup.authenticator.credentialId;
      return signLoginCard(setup, card, { signer: attacker });
    },
    { fetchImpl: fake.fetchImpl },
  );
  assert.equal(result.ok, false);
  assert.equal(result.reason, "bad_signature");
  assert.equal(fake.calls.length, 0);
  assert.equal(fs.existsSync(path.join(setup.stateDir, "httpbin-login-executed.txt")), false);
  assertPasswordAbsentEverywhere(setup.stateDir, logs);
});

test("G11 e2e: refuse decision never logs in", async () => {
  const setup = await setupRegistered("refuse");
  const fake = makeFakeHttpbin({});
  const { result, logs } = await runGatedWithReply(
    setup,
    (card) => signLoginCard(setup, card, { decision: "refuse" }),
    { fetchImpl: fake.fetchImpl },
  );
  assert.equal(result.ok, false);
  assert.equal(result.reason, "decision_not_approve");
  assert.equal(fake.calls.length, 0);
  assertPasswordAbsentEverywhere(setup.stateDir, logs);
});

test("G11 e2e: tampered website_login blob fails closed after approval, before login", async () => {
  const setup = await setupRegistered("tampered");
  const registryFile = path.join(setup.stateDir, "registry.json");
  const registry = JSON.parse(fs.readFileSync(registryFile, "utf8"));
  const ct = Buffer.from(registry.website_login.ciphertext, "base64url");
  ct[0] ^= 0x01;
  registry.website_login.ciphertext = ct.toString("base64url");
  fs.writeFileSync(registryFile, JSON.stringify(registry, null, 2));

  const fake = makeFakeHttpbin({});
  const { result, logs } = await runGatedWithReply(
    setup,
    (card) => signLoginCard(setup, card),
    { fetchImpl: fake.fetchImpl },
  );
  assert.equal(result.ok, false);
  assert.equal(result.reason, "website_login_decrypt_failed");
  assert.equal(fake.calls.length, 0);
  assert.equal(fs.existsSync(path.join(setup.stateDir, "httpbin-login-executed.txt")), false);
  assertPasswordAbsentEverywhere(setup.stateDir, logs);
});

test("G11 e2e: httpbin refusal after a verified approval writes no marker", async () => {
  const setup = await setupRegistered("httpbin401");
  const fake = makeFakeHttpbin({ forceStatus: 401 });
  const { result, logs } = await runGatedWithReply(
    setup,
    (card) => signLoginCard(setup, card),
    { fetchImpl: fake.fetchImpl },
  );
  assert.equal(result.ok, false);
  assert.equal(result.reason, "httpbin_login_refused");
  assert.equal(fake.calls.length, 1);
  assert.equal(fs.existsSync(path.join(setup.stateDir, "httpbin-login-executed.txt")), false);
  assertPasswordAbsentEverywhere(setup.stateDir, logs);
});

test("G11 gate: no website_login registered is a hard stop before any card or login", async () => {
  const setup = await setupRegistered("notregistered", { websiteLogin: false });
  const fake = makeFakeHttpbin({});
  const logs = [];
  const result = await gatedHttpbinLogin({
    stateDir: setup.stateDir,
    timeoutMs: 1000,
    pollMs: 25,
    fetchImpl: fake.fetchImpl,
    log: (line) => logs.push(line),
  });
  assert.equal(result.ok, false);
  assert.equal(result.reason, "website_login_not_registered");
  assert.deepEqual(logs, ["REFUSED: website_login_not_registered"]);
  assert.equal(fake.calls.length, 0);
  assert.equal(fs.existsSync(path.join(setup.stateDir, "cards")), false);
});

test("G11 push: login card POST pushes only {card_id,url}; public-key endpoint serves no private key", async () => {
  const setup = await setupRegistered("push");
  const { publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const jwk = publicKey.export({ format: "jwk" });
  const point = Buffer.concat([
    Buffer.from([0x04]),
    Buffer.from(jwk.x, "base64url"),
    Buffer.from(jwk.y, "base64url"),
  ]);
  saveSubscriptions(setup.stateDir, [
    {
      endpoint: "https://push.example.test/g11-sub",
      expirationTime: null,
      keys: { p256dh: b64u(point), auth: b64u(crypto.randomBytes(16)) },
    },
  ]);

  const pushCalls = [];
  const server = createServer({
    stateDir: setup.stateDir,
    pushSender: async (subscription, payload) => {
      pushCalls.push(payload);
      return { ok: true, status: 201, gone: false };
    },
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const keyRes = await fetch(`${base}/website-login/public-key`);
    assert.equal(keyRes.status, 200);
    const keyBody = await keyRes.json();
    assert.equal(keyBody.fingerprint, setup.serverKeys.fingerprint);
    assert.equal(keyBody.username, "dummy");
    const keyText = JSON.stringify(keyBody);
    assert.equal(keyText.includes(setup.serverKeys.private_jwk.d), false);
    assert.equal(keyText.includes(DUMMY_SITE_PASSWORD), false);

    const fake = makeFakeHttpbin({});
    const routingFetch = async (url, opts) => {
      if (String(url).startsWith(base)) return fetch(url, opts);
      return fake.fetchImpl(url, opts);
    };
    const { result, logs } = await runGatedWithReply(
      setup,
      (card) => signLoginCard(setup, card),
      { fetchImpl: routingFetch, serverUrl: base },
    );
    assert.equal(result.ok, true, result.reason);
    assert.equal(pushCalls.length, 1);
    assert.deepEqual(Object.keys(pushCalls[0]).sort(), ["card_id", "url"]);
    assert.equal(JSON.stringify(pushCalls[0]).includes(DUMMY_SITE_PASSWORD), false);
    assert.equal(JSON.stringify(pushCalls[0]).includes(LOGIN_ACTION), false);
    assertPasswordAbsentEverywhere(setup.stateDir, logs);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("G11 phone page: dummy password field, same-origin key fetch, ciphertext-only card field", () => {
  const html = fs.readFileSync(path.join(REPO, "phone", "index.html"), "utf8");
  assert.ok(html.includes('id="regSitePass"'), "registration must let Mike choose the dummy website password");
  assert.ok(html.includes('fetch("/website-login/public-key"'), "page must fetch the server public key same-origin");
  assert.ok(html.includes("encryptDummyWebsitePassword"), "page must encrypt the dummy password on the phone");
  assert.ok(html.includes("website_login: websiteLoginBlob"), "registration card must carry only the ciphertext blob");
  assert.ok(html.includes('$("regSitePass").value = ""'), "page must clear the dummy password input after use");
  assert.equal(html.includes(DUMMY_SITE_PASSWORD), false);
});
