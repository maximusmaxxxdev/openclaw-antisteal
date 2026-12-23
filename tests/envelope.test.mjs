// Gate G4 (Node half): envelope round-trip and tamper refusal.
import { test, before } from "node:test";
import assert from "node:assert/strict";

import {
  ACTION_MAX_CHARS,
  ActionTooLongError,
  assertActionAllowed,
  decryptCard,
  encryptCard,
} from "../src/envelope.mjs";
import { generateApprovalKeypair, keyFingerprint } from "../src/unwrap.mjs";
import { canonicalJSON } from "../src/canonical.mjs";

const ACTION =
  "WORKSHOP-WONDERS-DUMMY-ACTION: list the demo folder and stop. <img src=x onerror=\"alert('inert')\">";

let kp;
let fingerprint;

before(async () => {
  kp = await generateApprovalKeypair();
  fingerprint = await keyFingerprint(kp.publicJwk);
});

function flipB64u(str, index = 5) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const chars = str.split("");
  const at = index % chars.length;
  const current = alphabet.indexOf(chars[at]);
  chars[at] = alphabet[(current + 7) % alphabet.length];
  return chars.join("");
}

async function makeCard(overrides = {}) {
  return encryptCard({
    exactAction: ACTION,
    recipientPublicJwk: kp.publicJwk,
    recipientFingerprint: fingerprint,
    ...overrides,
  });
}

test("Node<->Node round-trip: decrypted action is byte-identical", async () => {
  const { envelope, cardId, expiresAt } = await makeCard();
  const card = await decryptCard(envelope, kp.keyPair.privateKey);
  assert.equal(card.exact_action, ACTION);
  assert.equal(card.card_id, cardId);
  assert.equal(card.expires_at, expiresAt);
  assert.equal(card.v, 1);
  assert.equal(envelope.header.alg, "RSA-OAEP-256+A256GCM");
  assert.equal(envelope.header.recipient_fingerprint, fingerprint);
});

test("envelope JSON carries ciphertext only (no action substring)", async () => {
  const { envelope } = await makeCard();
  assert.equal(canonicalJSON(envelope).includes("WORKSHOP-WONDERS-DUMMY-ACTION"), false);
});

test("ciphertext bit flip refuses", async () => {
  const { envelope } = await makeCard();
  envelope.ciphertext = flipB64u(envelope.ciphertext, 3);
  await assert.rejects(() => decryptCard(envelope, kp.keyPair.privateKey));
});

test("wrapped key bit flip refuses", async () => {
  const { envelope } = await makeCard();
  envelope.wrapped_key = flipB64u(envelope.wrapped_key, 10);
  await assert.rejects(() => decryptCard(envelope, kp.keyPair.privateKey));
});

test("IV bit flip refuses", async () => {
  const { envelope } = await makeCard();
  envelope.iv = flipB64u(envelope.iv, 2);
  await assert.rejects(() => decryptCard(envelope, kp.keyPair.privateKey));
});

for (const field of ["card_id", "alg", "recipient_fingerprint", "expires_at"]) {
  test(`header field '${field}' tamper refuses (AAD covers it)`, async () => {
    const { envelope } = await makeCard();
    envelope.header[field] =
      field === "alg" ? "RSA-OAEP-256+A128GCM" : flipB64u(String(envelope.header[field]), 4);
    await assert.rejects(() => decryptCard(envelope, kp.keyPair.privateKey));
  });
}

test("header version tamper refuses", async () => {
  const { envelope } = await makeCard();
  envelope.header.v = 2;
  await assert.rejects(() => decryptCard(envelope, kp.keyPair.privateKey));
});

test("envelope version tamper refuses", async () => {
  const { envelope } = await makeCard();
  envelope.v = 2;
  await assert.rejects(() => decryptCard(envelope, kp.keyPair.privateKey));
});

test("actions over the cap are refused at creation, never truncated", async () => {
  assert.throws(() => assertActionAllowed("x".repeat(ACTION_MAX_CHARS + 1)), ActionTooLongError);
  await assert.rejects(
    () =>
      encryptCard({
        exactAction: "x".repeat(ACTION_MAX_CHARS + 1),
        recipientPublicJwk: kp.publicJwk,
        recipientFingerprint: fingerprint,
      }),
    ActionTooLongError,
  );
  const ok = "x".repeat(ACTION_MAX_CHARS);
  assert.equal(assertActionAllowed(ok), ok);
});

test("empty action is refused", () => {
  assert.throws(() => assertActionAllowed(""));
});
