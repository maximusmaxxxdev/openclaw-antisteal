#!/usr/bin/env bash
# Dummy demo — ordered, copy-pasteable. DUMMY ONLY: the passphrase below is a
# throwaway test passphrase for the dummy phase; no real passphrase exists until
# the dummy gates pass (PLAN.md §2, §7).
#
# The phone steps are MANUAL and must run on Mike's phone (or the test browser
# for the automated equivalent). Nothing here sends, emails or publishes files.
set -euo pipefail
cd "$(dirname "$0")/.."

PORT="${EAC_PORT:-8787}"
STATE_DIR="${EAC_STATE_DIR:-$PWD/state}"
export EAC_STATE_DIR="$STATE_DIR"

echo "== 0. Prerequisites =="
node --version
echo "state dir: $STATE_DIR"
echo

echo "== 1. Start the server (leave it running in another terminal) =="
echo "   node server/server.mjs --port $PORT"
echo "   Then open the phone page as a direct top-level page:"
echo "     localhost test : http://localhost:$PORT/"
echo "     real phone     : https://<your-tunnel-host>/   (HTTPS only — never an http tunnel)"
echo

echo "== 2. Registration card (MANUAL, on the phone) =="
echo "   1) Enter a THROWAWAY TEST passphrase (dummy phase only), 8+ chars."
echo "   1b) Enter a DUMMY website password for the httpbin login (8+ chars, no"
echo "       spaces or slash). It is encrypted on the phone and saved as"
echo "       ciphertext only; never type it into a shell, a log, or chat."
echo "   2) Tap 'Create my passkey and registration card'; confirm with the device passcode."
echo "   3) Copy the registration card JSON into a file, e.g. /tmp/eac-registration-card.json"
echo "   4) Register it with the agent:"
echo "        node agent/register.mjs --card /tmp/eac-registration-card.json"
echo "   (Keep the throwaway passphrase only until the dummy is proved, then discard it.)"
echo

echo "== 3. Create the dummy approval card =="
node agent/create-card.mjs --action-file demo/dummy-action.txt
echo

echo "== 4. Approve on the phone (MANUAL) =="
echo "   Load the card id printed above, unlock with the passkey (PRF primary),"
echo "   read the exact action, then tap Approve. The signed reply is submitted."
echo "   Recovery path check: repeat with a second card using 'Unlock with recovery passphrase'."
echo

echo "== 5. Verify and run the dummy action once =="
echo "   node agent/verify-and-run-dummy.mjs --card-id <card_id>"
echo "   Expected: EXECUTED ... marker=$STATE_DIR/dummy-executed.txt"
echo

echo "== 6. Prove replay is refused =="
echo "   node agent/verify-and-run-dummy.mjs --card-id <card_id>"
echo "   Expected: REFUSED: nonce_consumed"
echo

echo "== 7. Evidence =="
echo "   cat $STATE_DIR/dummy-executed.txt"
echo "   cat $STATE_DIR/ledger.jsonl"
echo "   npm test"
echo "   node tests/browser-e2e.mjs"
echo
echo "== 8. Dummy website-password login (gate G11, MANUAL phone approval) =="
echo "   Server must be running (step 1) so the card can push to the phone:"
echo "     EAC_SERVER_URL=http://127.0.0.1:$PORT node agent/gated-httpbin-login.mjs --timeout-seconds 300"
echo "   Expected: BLOCKED ... (push carries card id only), then on the phone"
echo "   unlock, read the exact login action, Approve. Tool then prints"
echo "     EXECUTED ... httpbin_authenticated=true marker=.../httpbin-login-executed.txt"
echo "   Any REFUSED: <reason> line means no login was confirmed. The dummy"
echo "   password, request URL and Authorization header are never printed."
