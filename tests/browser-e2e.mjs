#!/usr/bin/env node
// Browser gate (G1/G2 browser half, G4 rendering half, G5 inert markup in the
// real page, G6 clear-site-data survival) driving the REAL phone/index.html in
// the local Chromium lane.
//
// Reported per-API. Any API this test browser cannot exercise is marked
// UNPROVEN and deferred to the real-device gate G7 — never claimed as passed.
// The PRF path here uses Chromium's virtual authenticator, which proves the
// page code path only; Safari PRF on Mike's phone is gate G0/G7.
//
// Requires (not npm dependencies of this project):
//   * puppeteer-core from the existing local lane (~/workspace/tools/chromium-bench)
//   * Chrome for Testing 156 from ~/.cache/ms-playwright/cft-156.0.8078.47
// Override with EAC_PUPPETEER_CORE / EAC_CHROME if needed.
//
// Usage: node tests/browser-e2e.mjs

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import process from "node:process";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

import { createServer } from "../server/server.mjs";
import { registerCard } from "../agent/register.mjs";
import { createCard } from "../agent/create-card.mjs";
import { verifyAndRun } from "../agent/verify-and-run-dummy.mjs";
import {
  decryptWebsitePassword,
  loadOrCreateWebsiteLoginKeys,
} from "../src/website-login.mjs";
import { randomBytes, sha256B64u, canonicalBytes } from "../src/canonical.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..");
const HOME = process.env.HOME;
const ACTION = fs
  .readFileSync(path.join(REPO, "demo", "dummy-action.txt"), "utf8")
  .replace(/\r?\n$/, "");

const results = [];
function record(api, status, detail) {
  results.push({ api, status, detail });
  console.log(`API ${api.padEnd(26)} ${status.padEnd(9)} ${detail}`);
}

function loadPuppeteer() {
  const require = createRequire(import.meta.url);
  const candidates = [
    process.env.EAC_PUPPETEER_CORE,
    path.join(HOME, "workspace/tools/chromium-bench/node_modules/puppeteer-core"),
    path.join(REPO, "node_modules/puppeteer-core"),
  ].filter(Boolean);
  for (const c of candidates) {
    if (fs.existsSync(path.join(c, "package.json"))) {
      return require(c);
    }
  }
  throw new Error(
    `puppeteer-core not found (checked: ${candidates.join(", ")}). The project has zero npm dependencies by design; the test uses the existing local lane.`,
  );
}

function findChrome() {
  const candidates = [
    process.env.EAC_CHROME,
    path.join(HOME, ".cache/ms-playwright/cft-156.0.8078.47/chrome-linux64/chrome"),
    path.join(HOME, ".cache/ms-playwright/chromium-1255/chrome-linux64/chrome"),
    path.join(HOME, ".cache/ms-playwright/chromium-1248/chrome-linux64/chrome"),
  ].filter(Boolean);
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error(`no Chromium binary found (checked: ${candidates.join(", ")})`);
}

const GA = 1400; // ms between a UI action and the wait, so the handler starts
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function unlock(page, { usePrf, passphrase }) {
  if (usePrf) {
    await page.click("#btnUnlockPasskey");
  } else {
    await page.type("#recPass", passphrase);
    await page.click("#btnUnlockRecovery");
  }
  await page.waitForFunction(
    () => {
      const a = document.getElementById("action");
      const m = document.getElementById("msg");
      return (!a.hidden && a.textContent.length > 0) || m.className === "error";
    },
    { timeout: 60000 },
  );
}

async function loadCard(page, cardId) {
  // Manual card-id fallback lives in a collapsed <details> on the phone page.
  await page.$eval("#manualCard", (el) => { el.open = true; });
  await page.$eval("#cardId", (el) => { el.value = ""; });
  await page.type("#cardId", cardId);
  await page.click("#btnLoad");
  await page.waitForFunction(
    () => document.getElementById("msg").textContent.startsWith("Card loaded") ||
          document.getElementById("msg").className === "error",
    { timeout: 15000 },
  );
}

async function readPageState(page) {
  return page.evaluate(async () => {
    const action = document.getElementById("action");
    const dbs = typeof indexedDB.databases === "function" ? await indexedDB.databases() : [];
    return {
      msg: document.getElementById("msg").textContent,
      msgClass: document.getElementById("msg").className,
      actionHidden: action.hidden,
      actionText: action.textContent,
      actionChildren: action.children.length,
      imgCount: document.querySelectorAll("img").length,
      scriptCount: document.querySelectorAll("#action script").length,
      approveDisabled: document.getElementById("btnApprove").disabled,
      refuseDisabled: document.getElementById("btnRefuse").disabled,
      meta: document.getElementById("meta").textContent,
      cookie: document.cookie,
      lsLength: localStorage.length,
      ssLength: sessionStorage.length,
      idbCount: dbs.length,
      reply: document.getElementById("replyOut").value,
    };
  });
}

async function main() {
  let puppeteer;
  let chromeExe;
  try {
    puppeteer = loadPuppeteer();
    chromeExe = findChrome();
  } catch (err) {
    record("lane", "BLOCKED", err.message);
    return 2;
  }

  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "eac-browser-"));
  const server = createServer({ stateDir });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const origin = `http://localhost:${port}`;
  const base = `${origin}/`;

  let browser;
  const consoleLines = [];
  try {
    browser = await puppeteer.launch({
      executablePath: chromeExe,
      headless: true,
      args: [
        "--no-sandbox",
        "--disable-dev-shm-usage",
        "--no-proxy-server",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-sync",
        "--disable-breakpad",
        "--disable-domain-reliability",
        "--metrics-recording-only",
        "--no-pings",
        "--disable-extensions",
        "--disable-features=Translate,MediaRouter,OptimizationHints,PrivacySandboxSettings4",
        "--password-store=basic",
        "--use-mock-keychain",
      ],
    });
    console.log(`browser: ${chromeExe} (puppeteer-core ${require_version(puppeteer)})`);
    console.log(`server: ${base} state: ${stateDir}`);

    const page = await browser.newPage();
    await page.setViewport({ width: 420, height: 900 });
    page.on("pageerror", (e) => consoleLines.push(`pageerror: ${e.message}`));
    page.on("console", (m) => {
      if (m.type() === "error") consoleLines.push(`console.error: ${m.text()}`);
    });

    // ---- virtual authenticator (Chromium's test authenticator) ----
    const cdp = await page.createCDPSession();
    await cdp.send("WebAuthn.enable");
    let hasPrf = true;
    let authId;
    try {
      const added = await cdp.send("WebAuthn.addVirtualAuthenticator", {
        options: {
          protocol: "ctap2",
          ctap2Version: "ctap2_1",
          transport: "internal",
          hasResidentKey: true,
          hasUserVerification: true,
          isUserConsenting: true,
          isUserVerified: true,
          hasPrf: true,
          automaticPresenceSimulation: true,
        },
      });
      authId = added.authenticatorId;
    } catch (err) {
      hasPrf = false;
      record("virtual_authenticator_prf", "UNPROVEN", `hasPrf option refused: ${err.message}`);
      const added = await cdp.send("WebAuthn.addVirtualAuthenticator", {
        options: {
          protocol: "ctap2",
          ctap2Version: "ctap2_1",
          transport: "internal",
          hasResidentKey: true,
          hasUserVerification: true,
          isUserConsenting: true,
          isUserVerified: true,
          automaticPresenceSimulation: true,
        },
      });
      authId = added.authenticatorId;
      record("virtual_authenticator", "PASS", `authenticatorId=${authId} (no PRF option)`);
    }
    if (hasPrf) record("virtual_authenticator_prf", "PASS", `authenticatorId=${authId}`);

    // ---- 1. load phone page ----
    const resp = await page.goto(base, { waitUntil: "domcontentloaded" });
    if (resp.status() !== 200) throw new Error(`page status ${resp.status()}`);
    const secure = await page.evaluate(() => ({ secure: window.isSecureContext, top: window.top === window.self }));
    record("page_load", secure.secure && secure.top ? "PASS" : "FAIL", `status=200 isSecureContext=${secure.secure} topLevel=${secure.top}`);
    if (!secure.secure || !secure.top) throw new Error("page is not a top-level secure context");

    // ---- 2. registration (Mike-operated flow, driven through the real inputs) ----
    // ?mode=register opens the registration section (plain load keeps it
    // collapsed); the dummy website password field is part of the format.
    await page.goto(`${origin}/?mode=register`, { waitUntil: "domcontentloaded" });
    const passphrase = randomBytes(18).toString("base64url"); // throwaway, memory only
    const browserSitePassword = `dummy-browser-${randomBytes(4).toString("hex")}`; // dummy only, memory only
    await page.type("#regPass", passphrase);
    await page.type("#regSitePass", browserSitePassword);
    await page.click("#btnRegister");
    await page.waitForFunction(
      () => document.getElementById("regOut").value.length > 0 || document.getElementById("msg").className === "error",
      { timeout: 90000 },
    );
    let st = await readPageState(page);
    let regText = await page.$eval("#regOut", (el) => el.value);
    if (!regText) {
      record("passkey_create", "FAIL", st.msg);
      throw new Error(`registration failed: ${st.msg}`);
    }
    const regCard = JSON.parse(regText);
    record("passkey_create", "PASS", `credential_id=${regCard.passkey.credential_id.slice(0, 12)}… uv=required`);

    const prfOk = regCard.prf_status === "ok";
    if (prfOk) {
      record("prf_eval", "PASS", "Chromium virtual authenticator returned a PRF result at creation");
    } else {
      record("prf_eval", "UNPROVEN", "test browser returned no PRF result; deferred to G0/G7 (real iPhone Safari). Recovery path used below.");
    }
    record(
      "get_public_key_spki",
      regCard.passkey.public_key_spki ? "PASS" : "FALLBACK",
      regCard.passkey.public_key_spki ? "PublicKeyCredential.getPublicKey() available" : "used attestation_object parsing",
    );
    record("fingerprint", regCard.fingerprint ? "PASS" : "FAIL", `fingerprint=${regCard.fingerprint}`);

    // G11 browser half: registration card carries the dummy website password
    // as ciphertext only; it decrypts under the server key in this state dir.
    const browserKeys = await loadOrCreateWebsiteLoginKeys(stateDir);
    let siteBlobStatus = "FAIL";
    try {
      const decrypted = await decryptWebsitePassword(regCard.website_login, browserKeys.private_jwk);
      siteBlobStatus =
        decrypted === browserSitePassword && !regText.includes(browserSitePassword) ? "PASS" : "FAIL";
    } catch {
      siteBlobStatus = "FAIL";
    }
    record(
      "website_login_blob",
      siteBlobStatus,
      `kind=${regCard.website_login?.kind || "missing"} fingerprint_matches=${regCard.website_login?.recipient_fingerprint === browserKeys.fingerprint} plaintext_absent=${!regText.includes(browserSitePassword)}`,
    );
    if (siteBlobStatus !== "PASS") throw new Error("website_login blob check failed");

    // Back to the normal card view for the approval flow.
    await page.goto(base, { waitUntil: "domcontentloaded" });

    // registry on the agent side (same validator as agent/register.mjs --card)
    const registry = await registerCard({ stateDir, card: regCard });
    record("agent_register", "PASS", `fingerprint=${registry.fingerprint} prf_status=${registry.prf_status}`);

    // ---- 3. Node-made card loaded and decrypted in the page ----
    const card = await createCard({ stateDir, actionText: ACTION });
    await loadCard(page, card.card_id);
    await unlock(page, { usePrf: prfOk, passphrase });
    st = await readPageState(page);
    const identical = st.actionText === ACTION && !st.actionHidden;
    record(
      "node_card_decrypt_display",
      identical ? "PASS" : "FAIL",
      `bytes=${Buffer.byteLength(st.actionText)}/${Buffer.byteLength(ACTION)} identical=${identical} msg="${st.msg}"`,
    );
    if (!identical) throw new Error(`decrypt/display failed: ${st.msg}`);
    record(
      "verbatim_inert_markup",
      st.imgCount === 0 && st.actionChildren === 0 && st.scriptCount === 0 ? "PASS" : "FAIL",
      `img=${st.imgCount} childElementsInAction=${st.actionChildren} scriptElements=${st.scriptCount}`,
    );
    record(
      "unwrap_path_metadata",
      st.meta.includes(prfOk ? "passkey PRF (primary)" : "recovery passphrase (recovery only)") ? "PASS" : "FAIL",
      st.meta.replace(/\s+/g, " ").slice(0, 200),
    );
    record(
      "storage_no_key_custody",
      st.cookie === "" && st.lsLength === 0 && st.ssLength === 0 && st.idbCount === 0 ? "PASS" : "FAIL",
      `cookie="${st.cookie}" localStorage=${st.lsLength} sessionStorage=${st.ssLength} indexedDB=${st.idbCount}`,
    );

    // ---- 4. G6: clear site data, reload, re-fetch wrapped blobs, re-unwrap ----
    await cdp.send("Storage.clearDataForOrigin", { origin, storageTypes: "all" });
    await page.reload({ waitUntil: "domcontentloaded" });
    await loadCard(page, card.card_id);
    await unlock(page, { usePrf: prfOk, passphrase });
    st = await readPageState(page);
    record(
      "clear_site_data_rewrap",
      st.actionText === ACTION && !st.approveDisabled ? "PASS" : "FAIL",
      `after Storage.clearDataForOrigin + reload: decrypted=${st.actionText === ACTION} via=${prfOk ? "passkey-prf" : "recovery-passphrase"}`,
    );
    if (st.actionText !== ACTION) throw new Error("re-unwrap after clearing site data failed");

    // ---- 5. approve -> passkey signs the binding -> Node verifies -> marker once ----
    await page.click("#btnApprove");
    await page.waitForFunction(
      () => document.getElementById("replyOut").value.length > 0 &&
            (document.getElementById("msg").textContent.includes("submitted") || document.getElementById("msg").className === "error"),
      { timeout: 60000 },
    );
    st = await readPageState(page);
    const reply = JSON.parse(st.reply);
    record("assertion_sign", reply.signature ? "PASS" : "FAIL", `decision=${reply.binding.decision} unwrap_path=${reply.unwrap_path} signature_len=${reply.signature.length}`);
    record("reply_submitted", st.msg.includes("submitted") ? "PASS" : "FAIL", `msg="${st.msg}"`);

    const run1 = await verifyAndRun({ stateDir, cardId: card.card_id, reply, expectedOrigin: origin });
    const marker = path.join(stateDir, "dummy-executed.txt");
    record(
      "node_verify_and_run",
      run1.ok && fs.existsSync(marker) ? "PASS" : "FAIL",
      run1.ok ? `EXECUTED marker lines=${fs.readFileSync(marker, "utf8").split("\n").filter(Boolean).length}` : `REFUSED: ${run1.reason}`,
    );
    const run2 = await verifyAndRun({ stateDir, cardId: card.card_id, reply, expectedOrigin: origin });
    record("replay_refused", !run2.ok && run2.reason === "nonce_consumed" ? "PASS" : "FAIL", `second submission: ${run2.ok ? "EXECUTED" : `REFUSED: ${run2.reason}`}`);

    // ---- 6. G4 rendering half: tampered card -> generic line, disabled buttons ----
    const tampered = await createCard({ stateDir, actionText: ACTION });
    const tFile = path.join(stateDir, "cards", `${tampered.card_id}.json`);
    const tStored = JSON.parse(fs.readFileSync(tFile, "utf8"));
    const ctBytes = Buffer.from(tStored.envelope.ciphertext, "base64url");
    ctBytes[0] ^= 0x01;
    tStored.envelope.ciphertext = ctBytes.toString("base64url");
    fs.writeFileSync(tFile, JSON.stringify(tStored, null, 2));
    await loadCard(page, tampered.card_id);
    await unlock(page, { usePrf: prfOk, passphrase });
    st = await readPageState(page);
    const generic = st.msg === "This card could not be decrypted.";
    record(
      "tampered_card_display_refused",
      generic && st.actionHidden && st.actionText === "" && st.approveDisabled && st.refuseDisabled ? "PASS" : "FAIL",
      `msg="${st.msg}" actionHidden=${st.actionHidden} approveDisabled=${st.approveDisabled} refuseDisabled=${st.refuseDisabled}`,
    );
    record(
      "tampered_card_no_marker",
      !fs.existsSync(path.join(stateDir, "dummy-executed.txt")) ||
        !fs.readFileSync(marker, "utf8").includes(tampered.card_id)
        ? "PASS"
        : "FAIL",
      "no marker line for the tampered card",
    );

    if (consoleLines.length) console.log(`page console notes: ${consoleLines.join(" | ")}`);
  } finally {
    if (browser) await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }

  const failed = results.filter((r) => r.status === "FAIL");
  const unproven = results.filter((r) => r.status === "UNPROVEN");
  console.log(
    `summary: ${results.filter((r) => r.status === "PASS").length} pass, ${failed.length} fail, ${unproven.length} unproven-in-browser (deferred to G7)`,
  );
  return failed.length === 0 ? 0 : 1;
}

function require_version(puppeteer) {
  try {
    const require = createRequire(import.meta.url);
    const resolved = require.resolve(path.join(process.env.HOME, "workspace/tools/chromium-bench/node_modules/puppeteer-core"));
    void resolved;
    return JSON.parse(
      fs.readFileSync(
        path.join(process.env.HOME, "workspace/tools/chromium-bench/node_modules/puppeteer-core/package.json"),
        "utf8",
      ),
    ).version;
  } catch {
    return "unknown";
  }
}

main()
  .then((code) => process.exit(code))
  .catch((err) => {
    console.error(`browser-e2e error: ${err.message}`);
    process.exit(1);
  });
