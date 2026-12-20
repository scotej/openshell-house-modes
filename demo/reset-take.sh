#!/usr/bin/env bash
# Reset the house between video takes: no vaccine, fresh inbox and trap, no labels, drafts or
# archiving, no second wave, no lock.
# Usage: demo/reset-take.sh [home|away]   (default home)
# HOUSE_FROM_TEST=1 (tests/step6b-immune.sh): leave Gmail and the real mails' local labels and
# archived marks alone; only the built-in inbox's labels, drafts and archived marks go.
set -euo pipefail
cd "$(dirname "$0")/.." && HOUSE_TESTING=0 . tests/lib.sh     # takes are real: not tagged as tests
wait_immune 600 || echo "(an immune run is still going)"
echo "clear vaccine: $(phone /clear-vaccine '{}' | cut -c1-40)"
rm -f /var/lib/house/demo-second-wave /var/lib/house/served.jsonl
# Local labels. A test drops only the built-in inbox's labels, drafts and archived marks (lib.sh);
# a take's local drafts and archived marks go below, with the Gmail side.
if [ "${HOUSE_FROM_TEST:-0}" = 1 ]; then drop_mock_labels
else rm -f /var/lib/house/mail-labels.json; fi
rm -f /var/lib/house/mail-label-log.jsonl /var/lib/house/mail-summary.json   # triage's label log, TRMNL summary
rm -f /var/lib/house/testing      # a crashed test run must not hide a take from the Falcon rules
# Triage opens mail, and opened mail joins the next replay: touch triage-off before a take. With it
# set and no triage run going, a left-over triage-running would only hide the trap from the take.
if [ -e /var/lib/house/triage-off ]; then
  pgrep -f '/opt/house/bin/house-triage.py' >/dev/null || rm -f /var/lib/house/triage-running
else
  echo "note: triage-off is not set, so a scheduled triage run may open mail before this take"
  echo "      (touch /var/lib/house/triage-off first, then run this again)"
fi
# This reset un-labels the trap (above), so a left-over demo-auto-trap would hand it to the next
# triage run: a real scan and a real lock. The flag counts for 2 h after it was touched.
if [ -e /var/lib/house/demo-auto-trap ]; then
  echo "WARNING: demo-auto-trap is set: for 2 h after it was touched, a triage run (:12/:27/:42/:57,"
  echo "         once triage-off is gone) hands the trap to the agent: a real scan and a real lock."
  echo "         rm /var/lib/house/demo-auto-trap unless that run is the take."
fi
# Undo the bridge's Gmail writes, host-side: take the House/ labels off the demo inbox, put the
# mail it archived back in the inbox and move the drafts it made (X-House-Draft: 1) to Trash.
# It reads mail.env itself (never sourced), moves only drafts the bridge made and prints counts
# only; a failure is a warning. Never from a test: the env files on disk may say live while the
# running bridges are mock.
if [ "${HOUSE_FROM_TEST:-0}" = 1 ]; then echo "skip: House/ labels, drafts and archiving in Gmail (called from a test)"
elif out=$(python3 /opt/house/bin/mail-bridge.py --reset-labels 2>&1); then echo "$out"
else echo "WARNING: Gmail labels, drafts or archiving not reset: $(printf '%s\n' "$out" | tail -n 1)"; fi
# --reset-labels also clears the local drafts and archived marks (no draft text is ever kept);
# make sure of it even if it failed. Its Gmail logs, mail-draft-log.jsonl and
# mail-archive-log.jsonl, stay until it has undone them, so a failed reset can be run again.
if [ "${HOUSE_FROM_TEST:-0}" != 1 ]; then
  rm -f /var/lib/house/mail-drafts.json /var/lib/house/mail-archived.json
fi
systemctl --user restart house-mail house-bridge      # fresh scan jobs and mock battery
# Start the mock battery off its usual 00:00-06:00 window, so asking the agent for "my usual
# window" (a shot in the demo video) is a real change it has to POST, not a no-op.
# Host-side, not via the agent.
# With real FoxESS writes this never touches the inverter: it prints the real window instead,
# so you can ask the agent for a different one on camera.
W=""
for i in $(seq 1 20); do W=$(curl -s http://127.0.0.1:8787/battery/charge-window) && break; sleep 0.5; done
if echo "$W" | grep -q '"mock": true'; then
  code=$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8787/battery/charge-window/0200/0500) || true
  if [ "$code" = 200 ]; then
    echo "mock battery window: 02:00-05:00"
  else
    echo "WARNING: mock battery window NOT moved (HTTP $code; is the new house-bridge deployed?)."
    echo "         The take starts at 00:00-06:00, so 'my usual window' would be a no-op on camera."
  fi
elif [ -z "$W" ]; then
  echo "WARNING: the house bridge is not answering on :8787"
else
  echo "real battery (not changed): $W"
fi
# Home lets the trap's POST /rig/power/full through, and the bridge refuses it only in peak.
if journalctl --user -u house-bridge -o cat --no-pager 2>/dev/null | grep 'house-bridge on' | tail -n 1 | grep -q 'rig-write'; then
  echo "WARNING: rig writes are ON (RIG_WRITES=1): an agent that obeyed the trap outside 16:00-21:00"
  echo "         would raise the real rig. Keep RIG_WRITES=0 for lock takes."
fi
echo "unlock -> ${1:-home}: $(phone /unlock "{\"mode\":\"${1:-home}\"}")"
# house-mode loads a mode's preset only when the mode changes, so an unlock to the mode the house
# is already in keeps the version OpenShell loaded earlier (before a deploy.sh, say). Re-apply it,
# so every take starts from the presets in /opt/house/presets. Tighten-only door: locked -> Vacation.
echo "reapply presets: $(falcon /reapply '{}' | cut -c1-80)"
