# OpenClaw AntiSteal

Approval cards the agent cannot read.

**Status: working demo, not an operational OpenClaw skill.** This repository holds the demo code behind the OpenClaw Challenge Round 2 entry. The dummy flow runs end to end on a real phone. The code is not yet packaged or hardened as a skill other people should install, and it protects sign-in approval only. It is not password custody, and it does not store or hand out real passwords.

## The problem

When an agent asks "may I do this?", the agent usually writes the question itself. A manipulated agent can show one action and run another, or read back what was approved and reshape it. A plain approval prompt does not close that hole, because the approval content travels in the clear and the decision comes back unsigned.

## How AntiSteal works

1. Registration happens on the phone. The user creates a dummy login password and a demo-only passphrase, then saves a passkey in the wallet. The passkey, through PRF, is the primary unlock, and the passphrase is a recovery fallback.
2. The exact action is encrypted to the public key from registration. The agent carries the card, and the agent cannot read it or reshape what the user is about to approve.
3. The user unlocks the card on the phone with the passkey, reads the exact action in plain words, and approves or refuses there. Markup-looking text inside a card renders as inert text, so a hostile action description cannot run code on the approval screen.
4. Only the signed decision travels back. The signature is verified before anything runs, and each card is single-use, so one approval allows one sign-in and nothing reusable is left behind.

Forged, tampered, replayed, and expired cards are refused.

## What the demo proves, and what it does not

The demo proves the dummy flow on a real iPhone: registration, an encrypted card, passkey unlock, approval, signature verification, and the dummy action executed once, with a replay refused. A second dummy flow gates a login against httpbin basic auth, a public test site, using dummy credentials only.

The demo does not prove an operational skill, protection for real accounts, or a sandbox over the agent. The gate covers the wrapper path in this code. A determined agent with shell access could bypass the wrapper script, and this repository does not claim otherwise. Secret custody tools and plain approval prompts already exist; the claim here is the specific combination of approval content encrypted to a user-created passkey-backed key, so the agent cannot read or reshape what the user approves, with the signed decision verified before anything runs once.

## Run the dummy

Requirements: Node 20 or later, and a phone that can open the phone page as a direct top-level HTTPS page. Never use an HTTP tunnel for the phone page.

```bash
npm test
node server/server.mjs --port 8787
```

Then follow `demo/run-dummy.sh`, which walks through registration on the phone, creating the dummy card, approving it, verifying the signed reply, and proving that a replay is refused. Use a throwaway passphrase and dummy credentials only.

## Layout

- `phone/` — the phone page where registration, unlock, and approval happen
- `agent/` — card creation, registration, and the gated dummy tools
- `server/` — the small server that holds cards and signed replies
- `src/` — envelope, assertion, passkey, and unwrap primitives
- `demo/` — the dummy action and the ordered dummy walkthrough
- `tests/` — unit and dummy end-to-end tests
- `skill/` — the draft skill wrapper used in the demo, not yet an installable skill

## Security notes for anyone trying it

Never commit runtime state. The `state/` folder, registration cards, private keys, and passphrases stay out of git, and the `.gitignore` in this repository covers them. Treat any passphrase created for the demo as throwaway, and never type a real password into the dummy flow.
