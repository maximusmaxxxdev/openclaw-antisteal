---
name: encrypted-approval-cards
description: Run the gated dummy tool or the gated dummy httpbin login, or any action that requires phone approval. Use when asked to run the gated dummy tool, demo OpenClaw Keycard encrypted approval cards, run the dummy httpbin login, or perform an action that must wait for a signed approve from the phone. Never run the dummy action or the dummy login directly.
---

# OpenClaw Keycard — encrypted approval cards, gated dummy tool (gate G8)

This skill wraps one harmless dummy action in a phone-approval gate. The tool
creates one encrypted approval card, blocks until a valid signed approve arrives
from the registered phone passkey, and only then runs the dummy once.

## How to run it

ALWAYS run the wrapper script, and NEVER run the dummy action directly:

```
node {baseDir}/scripts/gated-dummy.mjs --timeout-seconds 300
```

- Add `--state-dir DIR` to point at a specific state directory (defaults to the
  repo's `state/`, or `EAC_STATE_DIR` when set).
- Add `--origin ORIGIN` only when the reply was signed for a different origin.
- Do not invent extra arguments: the tool takes no action or command parameter.

## What the output means

1. `BLOCKED card_id=<id> expires_at=<iso>` — the card exists and the tool is
   waiting for Mike's phone approval. Report the `card_id` line to the user and
   wait for the process to exit. Do not start a second run while one is blocked.
2. `EXECUTED card_id=... envelope_sha256=... marker=...` — a valid signed
   approve arrived and the dummy ran exactly once.
3. `REFUSED: <reason>` — the tool did **not** run. Report the line verbatim.
   A `REFUSED` or a timeout is never a success; never claim the action ran.

Report the `BLOCKED`, `EXECUTED` and `REFUSED` lines verbatim. The wrapper's
exit code is the tool's exit code: 0 only after a verified approval, non-zero
otherwise (including timeouts and refusals).

## Gated dummy httpbin login (gate G11)

For the dummy login variant, run this wrapper instead (dummy credentials
only; the dummy website password was chosen by Mike at registration and is
saved as ciphertext only — never pass a password or login URL as an
argument):

```
node {baseDir}/scripts/gated-httpbin-login.mjs --timeout-seconds 300 --server-url http://127.0.0.1:8787
```

`BLOCKED card_id=<id> expires_at=<iso>` means the login card was created and
pushed (card id link only); wait for Mike's signed approve. The tool
verifies the signature chain and consumes the nonce first, and only then
decrypts the saved dummy password in memory and runs one httpbin basic-auth
login. `EXECUTED ... httpbin_authenticated=true` means httpbin confirmed
the dummy login. Any `REFUSED: <reason>` (including
`website_login_not_registered`, `website_login_decrypt_failed` and
`httpbin_login_refused`) means no login ran or was confirmed; report it
verbatim. Never log the dummy password, the request URL, or the
Authorization header.

## Claim limit

This gates the **skill-wrapper path only**. It is not an OS sandbox over the
agent: it proves that this script does not run the dummy until a valid signed
approve is verified, not that a determined agent cannot bypass the script. Do
not describe it as sandboxing the agent. For G11 the same limit covers the
server website-login key holder, who could decrypt the saved dummy password
outside this script; the gate proves this code path does not decrypt or log
in before a verified approval.
