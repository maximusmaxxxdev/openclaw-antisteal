// Gate G3 (Node half): forged, replayed, expired, wrong-card and wrong-decision
// replies are all refused; a valid approve verifies.
import { test, before } from "node:test";
import assert from "node:assert/strict";

import {
  buildBinding,
  createSimulatedPasskey,
  simulateAssertion,
  verifyReply,
} from "../src/assertion.mjs";
import { envelopeSha256B64u, encryptCard } from "../src/envelope.mjs";
import { generateApprovalKeypair, keyFingerprint } from "../src/unwrap.mjs";
import { b64u, randomBytes, randomUUIDv4 } from "../src/canonical.mjs";

const ACTION = "G3 dummy action: verify exactly one approve for one card.";
const RP_ID = "localhost";
const ORIGIN = "http://localhost";

let kp;
let fingerprint;
let authenticator;
let registry;

before(async () => {
  kp = await generateApprovalKeypair();
  fingerprint = await keyFingerprint(kp.publicJwk);
  authenticator = await createSimulatedPasskey({ rpId: RP_ID });
  registry = {
    v: 1,
    fingerprint,
    approval_public_jwk: kp.publicJwk,
    passkey: {
      credential_id: authenticator.credentialId,
      public_key_spki: authenticator.publicKeySpki,
      rp_id: RP_ID,
      user_verification: "required",
    },
  };
});

async function makeCard({ ttlMs = 5 * 60 * 1000, now = Date.now() } = {}) {
  const cardId = randomUUIDv4();
  const challenge = b64u(randomBytes(32));
  const nonce = b64u(randomBytes(16));
  const { envelope, expiresAt } = await encryptCard({
    exactAction: ACTION,
    recipientPublicJwk: kp.publicJwk,
    recipientFingerprint: fingerprint,
    cardId,
    nonce,
    issuedAt: new Date(now),
    ttlMs,
  });
  return {
    v: 1,
    card_id: cardId,
    challenge,
    nonce,
    envelope,
    action_sha256: "00",
    envelope_sha256: envelopeSha256B64u(envelope),
    created_at: new Date(now).toISOString(),
    expires_at: expiresAt,
  };
}

function bindingFor(card, decision = "approve") {
  return buildBinding({
    cardId: card.card_id,
    envelopeSha256: envelopeSha256B64u(card.envelope),
    decision,
    expiresAt: card.expires_at,
    nonce: card.nonce,
    challenge: card.challenge,
  });
}

test("valid approve verifies", async () => {
  const card = await makeCard();
  const reply = await simulateAssertion({
    authenticator,
    binding: bindingFor(card),
    origin: ORIGIN,
  });
  const res = await verifyReply({ reply, card, registry, expectedOrigin: ORIGIN });
  assert.equal(res.ok, true, res.reason);
  assert.equal(res.envelopeSha256, card.envelope_sha256);
});

test("forged key: signature from another credential is refused", async () => {
  const card = await makeCard();
  const attacker = await createSimulatedPasskey({ rpId: RP_ID });
  const reply = await simulateAssertion({
    authenticator: attacker,
    binding: bindingFor(card),
    origin: ORIGIN,
  });
  // Claim the registered credential id so the cheap id check passes; the
  // signature must still fail against the registered public key.
  reply.credential_id = authenticator.credentialId;
  const res = await verifyReply({ reply, card, registry });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "bad_signature");
});

test("forged key: unregistered credential id is refused before signing", async () => {
  const card = await makeCard();
  const attacker = await createSimulatedPasskey({ rpId: RP_ID });
  const reply = await simulateAssertion({
    authenticator: attacker,
    binding: bindingFor(card),
    origin: ORIGIN,
  });
  const res = await verifyReply({ reply, card, registry });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "credential_mismatch");
});

test("reply for card A replayed against card B is refused", async () => {
  const cardA = await makeCard();
  const cardB = await makeCard();
  const replyA = await simulateAssertion({
    authenticator,
    binding: bindingFor(cardA),
    origin: ORIGIN,
  });
  const res = await verifyReply({ reply: replyA, card: cardB, registry });
  assert.equal(res.ok, false);
  assert.ok(
    ["envelope_hash_mismatch", "challenge_mismatch"].includes(res.reason),
    res.reason,
  );
});

test("valid signature over a different envelope hash is refused", async () => {
  const card = await makeCard();
  const binding = bindingFor(card);
  binding.envelope_sha256 = b64u(randomBytes(32));
  const reply = await simulateAssertion({ authenticator, binding, origin: ORIGIN });
  const res = await verifyReply({ reply, card, registry });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "envelope_hash_mismatch");
});

test("expired reply is refused", async () => {
  const now = Date.now();
  const card = await makeCard({ ttlMs: -1000, now });
  const reply = await simulateAssertion({
    authenticator,
    binding: bindingFor(card),
    origin: ORIGIN,
  });
  const res = await verifyReply({ reply, card, registry, now });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "expired");
});

test("replayed nonce is refused", async () => {
  const card = await makeCard();
  const reply = await simulateAssertion({
    authenticator,
    binding: bindingFor(card),
    origin: ORIGIN,
  });
  const res = await verifyReply({
    reply,
    card,
    registry,
    consumedNonces: [card.nonce],
  });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "nonce_consumed");
});

test("refuse decision does not verify as an approval", async () => {
  const card = await makeCard();
  const reply = await simulateAssertion({
    authenticator,
    binding: bindingFor(card, "refuse"),
    origin: ORIGIN,
  });
  const res = await verifyReply({ reply, card, registry });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "decision_not_approve");
});

test("tampered clientDataJSON is refused", async () => {
  const card = await makeCard();
  const reply = await simulateAssertion({
    authenticator,
    binding: bindingFor(card),
    origin: ORIGIN,
  });
  // Edit a JSON field (keeps it well-formed) without re-signing.
  const data = JSON.parse(Buffer.from(reply.client_data_json, "base64url").toString("utf8"));
  data.origin = "https://evil.example";
  reply.client_data_json = Buffer.from(JSON.stringify(data)).toString("base64url");
  const res = await verifyReply({ reply, card, registry });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "bad_signature");
});

test("missing user-verification flag is refused", async () => {
  const card = await makeCard();
  const reply = await simulateAssertion({
    authenticator,
    binding: bindingFor(card),
    origin: ORIGIN,
    flags: 0x01, // UP only, no UV
  });
  const res = await verifyReply({ reply, card, registry });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "user_verification_missing");
});

test("wrong RP ID is refused", async () => {
  const card = await makeCard();
  const otherRp = await createSimulatedPasskey({ rpId: "evil.example" });
  const otherRegistry = {
    ...registry,
    passkey: {
      ...registry.passkey,
      credential_id: otherRp.credentialId,
      public_key_spki: otherRp.publicKeySpki,
      rp_id: RP_ID,
    },
  };
  const reply = await simulateAssertion({
    authenticator: otherRp,
    binding: bindingFor(card),
    origin: ORIGIN,
  });
  const res = await verifyReply({ reply, card, registry: otherRegistry });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "rp_id_mismatch");
});

test("wrong origin is refused when an origin is pinned", async () => {
  const card = await makeCard();
  const reply = await simulateAssertion({
    authenticator,
    binding: bindingFor(card),
    origin: "https://evil.example",
  });
  const res = await verifyReply({
    reply,
    card,
    registry,
    expectedOrigin: ORIGIN,
  });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "origin_mismatch");
});
