// Gate G9 (Node half): both wraps open the SAME approval private key; wrong
// secrets and cross-path confusion fail closed.
import { test, before } from "node:test";
import assert from "node:assert/strict";

import {
  PBKDF2_ITERATIONS,
  PRF_SALT_BYTES,
  PASSPHRASE_SALT_BYTES,
  WRAP_INFO,
  derivePassphraseWrapKey,
  generateApprovalKeypair,
  keyFingerprint,
  unwrapApprovalKeyWithPassphrase,
  unwrapApprovalKeyWithPrf,
  wrapApprovalKeyWithPassphrase,
  wrapApprovalKeyWithPrf,
} from "../src/unwrap.mjs";
import { decryptCard, encryptCard } from "../src/envelope.mjs";
import { randomBytes } from "../src/canonical.mjs";

const ACTION = "G9 dummy action: show both unwrap paths open the same key.";
const PRF_OUTPUT = randomBytes(32);
const PRF_SALT = randomBytes(PRF_SALT_BYTES);
const PASS_SALT = randomBytes(PASSPHRASE_SALT_BYTES);
const PASSPHRASE = randomBytes(18).toString("base64url"); // throwaway, in memory only

let kp;
let fingerprint;
let prfBlob;
let passBlob;
let envelope;

before(async () => {
  kp = await generateApprovalKeypair();
  fingerprint = await keyFingerprint(kp.publicJwk);
  prfBlob = await wrapApprovalKeyWithPrf(kp.privateJwk, PRF_OUTPUT, PRF_SALT);
  passBlob = await wrapApprovalKeyWithPassphrase(kp.privateJwk, PASSPHRASE, PASS_SALT);
  ({ envelope } = await encryptCard({
    exactAction: ACTION,
    recipientPublicJwk: kp.publicJwk,
    recipientFingerprint: fingerprint,
  }));
});

test("pinned PBKDF2 iteration count is 210000", () => {
  assert.equal(PBKDF2_ITERATIONS, 210000);
});

test("PRF wrap unwraps the same key and decrypts the card", async () => {
  const key = await unwrapApprovalKeyWithPrf(prfBlob, PRF_OUTPUT);
  const card = await decryptCard(envelope, key);
  assert.equal(card.exact_action, ACTION);
});

test("passphrase wrap unwraps the same key and decrypts the card", async () => {
  const key = await unwrapApprovalKeyWithPassphrase(passBlob, PASSPHRASE);
  const card = await decryptCard(envelope, key);
  assert.equal(card.exact_action, ACTION);
});

test("wrong PRF output refuses", async () => {
  await assert.rejects(() => unwrapApprovalKeyWithPrf(prfBlob, randomBytes(32)));
});

test("wrong passphrase refuses", async () => {
  await assert.rejects(() => unwrapApprovalKeyWithPassphrase(passBlob, `${PASSPHRASE}x`));
});

test("cross-path: PRF blob relabelled as passphrase refuses", async () => {
  const forced = { ...prfBlob, kind: "passphrase", info: WRAP_INFO.passphrase };
  await assert.rejects(() => unwrapApprovalKeyWithPassphrase(forced, PASSPHRASE));
});

test("cross-path: passphrase blob relabelled as PRF refuses", async () => {
  const forced = { ...passBlob, kind: "prf", info: WRAP_INFO.prf };
  await assert.rejects(() => unwrapApprovalKeyWithPrf(forced, PRF_OUTPUT));
});

test("tampered blob salt refuses (blob metadata is authenticated)", async () => {
  const tampered = { ...prfBlob, salt: prfBlob.salt.replace(/^./, prfBlob.salt[0] === "A" ? "B" : "A") };
  await assert.rejects(() => unwrapApprovalKeyWithPrf(tampered, PRF_OUTPUT));
});

test("blob iterations must equal the pinned constant", async () => {
  await assert.rejects(() =>
    unwrapApprovalKeyWithPassphrase({ ...passBlob, iterations: 1000 }, PASSPHRASE),
  );
});

test("passphrase derivation refuses a non-pinned iteration count", async () => {
  await assert.rejects(() => derivePassphraseWrapKey(PASSPHRASE, PASS_SALT, 1000));
});

test("fingerprint is stable and key-specific", async () => {
  assert.equal(await keyFingerprint(kp.publicJwk), fingerprint);
  const other = await generateApprovalKeypair();
  assert.notEqual(await keyFingerprint(other.publicJwk), fingerprint);
});
