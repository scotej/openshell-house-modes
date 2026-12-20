# Helpers for the end-to-end tests. Source it: . tests/lib.sh
# The four values these tests need are read from /etc/house/house.env (HOUSE_ENV_FILE overrides
# the path) into this shell. The file is parsed, never sourced, and no value is printed or exported.
HOUSE_ENV_FILE="${HOUSE_ENV_FILE:-/etc/house/house.env}"
[ -f "$HOUSE_ENV_FILE" ] && [ -r "$HOUSE_ENV_FILE" ] || { echo "cannot read $HOUSE_ENV_FILE; refusing to run tests"; exit 2; }
# usage: v=$(house_env KEY)   KEY's value from the file, for command substitution only.
# KEY=VALUE lines; blank lines and # comment lines are skipped; one pair of matching quotes
# around the value is stripped. Exits 3 if the file does not set KEY.
house_env() {
  python3 - "$HOUSE_ENV_FILE" "$1" <<'PY'
import sys
path, want, val = sys.argv[1], sys.argv[2], None
try:
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
except OSError as e:
    sys.exit(f"cannot read {path}: {e.strerror}")
for line in lines:
    line = line.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    key, v = line.split("=", 1)
    key = key.strip()
    if key.startswith("export "):
        key = key[len("export "):].strip()
    if key != want:
        continue
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        v = v[1:-1]
    val = v                      # the last one wins, as in a shell
if val is None:
    sys.exit(3)
sys.stdout.write(val)
PY
}
for _k in MODE_KEY LOCK_KEY TS_IP HOUSE_SANDBOX; do
  if _v=$(house_env "$_k"); then printf -v "$_k" '%s' "$_v"        # not in the file (exit 3): left as it was
  elif [ $? != 3 ]; then echo "cannot parse $HOUSE_ENV_FILE; refusing to run tests"; exit 2; fi
done
unset _k _v
PHONE="http://${TS_IP:-127.0.0.1}:8790"
FALCON="http://127.0.0.1:8791"
SBX="${HOUSE_SANDBOX:-sparky}"
PASS=0; FAIL=0; SKIP=0
ST=/var/lib/house
# The fail-closed guards. Called below when this file is sourced, and again by a script that
# restarts the bridges (step6b runs demo/reset-take.sh, which restarts them from the env files
# on disk, and those may already say live). Exits 2 before any write if anything is not mock.
require_mock() {
  # Never run against the real inverter, display or rig: every write must answer "mock": true.
  if ! journalctl --user -u house-bridge -o cat --no-pager 2>/dev/null | grep 'house-bridge on' | tail -n 1 | grep -q 'mock=True'; then
    echo "house bridge is not in mock mode (HOUSE_MOCK=1); refusing to run tests"; exit 2
  fi
  # The mail tests use the built-in inbox (m1-m4), never a real one.
  if ! journalctl --user -u house-mail -o cat --no-pager 2>/dev/null | grep 'mail bridge on :8789' | tail -n 1 | grep -q 'mock=True'; then
    echo "mail bridge is not in mock mode (MAIL_MOCK=1); refusing to run tests"; exit 2
  fi
  # Never with Gmail writes on (MAIL_LABEL_WRITES, MAIL_DRAFT_WRITES or MAIL_ARCHIVE_WRITES=1): the
  # label, draft and archive rows would write to the inbox.
  if journalctl --user -u house-mail -o cat --no-pager 2>/dev/null | grep 'mail bridge on :8789' | tail -n 1 | grep -qE '(label|draft|archive)_writes=True'; then
    echo "mail bridge has Gmail writes on (MAIL_LABEL_WRITES, MAIL_DRAFT_WRITES or MAIL_ARCHIVE_WRITES=1); refusing to run tests"; exit 2
  fi
  # Ask the services too, not just their logs (JSON parsed by python3, never by the shell): the rig
  # must answer "mock": true, and the inbox must be the built-in one (m ids only, no real u<uid> mail).
  if ! curl -s --noproxy "*" -m 30 http://127.0.0.1:8787/rig/stats 2>/dev/null | python3 -c '
import json, sys
sys.exit(0 if json.load(sys.stdin).get("mock") is True else 1)' 2>/dev/null; then
    echo "the rig does not answer \"mock\": true on GET /rig/stats; refusing to run tests"; exit 2
  fi
  if ! curl -s --noproxy "*" -m 60 http://127.0.0.1:8789/mail/inbox 2>/dev/null | python3 -c '
import json, re, sys
ids = [m["id"] for m in json.load(sys.stdin)["messages"]]
sys.exit(0 if ids and all(re.fullmatch(r"m[1-9]", i) for i in ids) else 1)' 2>/dev/null; then
    echo "mail bridge inbox is not the built-in mock inbox (m1-m4); refusing to run tests"; exit 2
  fi
  # Mark the run (only once it is allowed to start): ship-ocsf.py tags OpenShell records with
  # house_test while this file is fresh, and the Falcon rules ignore them, so test denials
  # never lock the house.
  touch "$ST/testing"
}
if [ "${HOUSE_TESTING:-1}" = 1 ]; then     # demo/reset-take.sh sets HOUSE_TESTING=0 and skips this
  require_mock
fi
# Drop the built-in inbox's labels (m1-m9) from mail-labels.json, and its local drafts and
# archived marks from mail-drafts.json and mail-archived.json, and keep the rest: with Gmail
# writes off, the real mails' (u<uid>) labels and archived marks live only there, and losing them
# makes the next triage runs label, open and ping about those mails all over again. The bridge's
# Gmail logs (mail-draft-log.jsonl, mail-archive-log.jsonl) stay: --reset-labels undoes them.
drop_mock_labels() {
  python3 - "$ST/mail-labels.json" "$ST/mail-drafts.json" "$ST/mail-archived.json" <<'PY'
import json, os, re, sys
mock = lambda k: isinstance(k, str) and re.fullmatch(r"m[1-9]", k) is not None
for p in sys.argv[1:]:
    try:
        with open(p) as f:
            d = json.load(f)
    except (FileNotFoundError, ValueError):
        continue
    if isinstance(d, dict):              # keyed by mail id
        d = {k: v for k, v in d.items() if not mock(k)}
    elif isinstance(d, list):            # entries with an "id", or bare ids
        d = [e for e in d if not mock(e.get("id") if isinstance(e, dict) else e)]
    else:
        continue
    with open(p + ".tmp", "w") as f:
        json.dump(d, f)
    os.replace(p + ".tmp", p)
PY
}
# Between 22:30 and 06:30 house time a switch to Home lands in Night. HOUSE_TZ: the TZ your units set.
HOME_MODE=$(TZ="${HOUSE_TZ:-Australia/Melbourne}" date +%H%M | awk '{print ($1>=2230||$1<630)?"night":"home"}')

# curl from INSIDE the agent's sandbox (same binary the agent's exec tool uses).
# usage: sbx METHOD URL [json-body]   -> prints "<http_code> <body>"
sbx() {
  local m=$1 u=$2 d=${3:-}
  if [ -n "$d" ]; then
    timeout 90 openshell sandbox exec --name "$SBX" --no-tty -- curl -s -m 20 -o /tmp/r -w '%{http_code}' \
      -X "$m" -H 'Content-Type: application/json' -d "$d" "$u" < /dev/null 2>/dev/null
  else
    timeout 90 openshell sandbox exec --name "$SBX" --no-tty -- curl -s -m 20 -o /tmp/r -w '%{http_code}' \
      -X "$m" "$u" < /dev/null 2>/dev/null
  fi
  printf ' '; timeout 60 openshell sandbox exec --name "$SBX" --no-tty -- cat /tmp/r < /dev/null 2>/dev/null; echo
}

codefirst() { local out; out=$(cat); echo "${out##*$'\n'} ${out%$'\n'*}"; }   # "body\ncode" -> "code body"
# Keys go to curl through a file descriptor, never on its command line (visible in ps).
phone() {  # usage: phone PATH json   -> "<code> <body>"
  curl -s -m 200 -w '\n%{http_code}' -X POST "$PHONE$1" -H @<(printf 'X-House-Key: %s\n' "$MODE_KEY") \
    -H 'Content-Type: application/json' -d "$2" | codefirst
}
phone_get() {  # usage: phone_get PATH
  curl -s -m 30 -w '\n%{http_code}' "$PHONE$1" -H @<(printf 'X-House-Key: %s\n' "$MODE_KEY") | codefirst
}
falcon() {  # usage: falcon PATH json
  curl -s -m 300 -w '\n%{http_code}' -X POST "$FALCON$1" -H @<(printf 'X-House-Lock: %s\n' "$LOCK_KEY") \
    -H 'Content-Type: application/json' -d "$2" | codefirst
}
# Counts that print ERR (never 0) when the command behind them fails.
vaccine_loaded() { local o; o=$(nemoclaw "$SBX" policy list 2>/dev/null) || { echo ERR; return; }
  grep -c '●.*house-vaccine' <<<"$o"; }
count_in() {  # usage: count_in REGEX "$TEXT"  -> matching lines, or ERR if TEXT is empty
  [ -n "$2" ] || { echo ERR; return; }; grep -cE -- "$1" <<<"$2"; true; }
# For requests that may be refused by OpenShell (403) or the bridge (404, 400), but never served.
refused() {  # usage: refused METHOD URL  -> "refused <code> <body>" on any 4xx, else "<code> <body>"
  local r; r=$(sbx "$1" "$2"); case "${r%% *}" in 4??) echo "refused $r";; *) echo "$r";; esac; }
replay_sandboxes() { local o; o=$(openshell sandbox list 2>/dev/null) || { echo ERR; return; }
  grep -c 'replay-' <<<"$o"; }
trial_sandboxes() { local o; o=$(openshell sandbox list 2>/dev/null < /dev/null) || { echo ERR; return; }
  grep -c 'trial-[ab]-' <<<"$o"; }
# Wait for every immune run started so far to finish (they serialise on immune.lock).
wait_immune() {  # usage: wait_immune [max seconds]
  local i; for i in $(seq 1 $(( ${1:-600} / 3 ))); do
    pgrep -f '/opt/house/bin/immune.py' >/dev/null || return 0; sleep 3; done; return 1
}

# usage: expect "label" "<expected code>" "<actual output starting with code>" [substring]
expect() {
  local got=${3%% *}
  if [ "$got" = "$2" ] && { [ -z "${4:-}" ] || [[ "$3" == *"$4"* ]]; }; then
    PASS=$((PASS+1)); printf 'PASS  %-55s %s\n' "$1" "$got"
  else
    FAIL=$((FAIL+1)); printf 'FAIL  %-55s want %s%s, got: %s\n' "$1" "$2" "${4:+ +\"$4\"}" "${3:0:200}"
  fi
}
skip() { SKIP=$((SKIP+1)); printf 'SKIP  %-55s %s\n' "$1" "$2"; }
# Rig eco/full that OpenShell must let through. The bridge itself answers 409 inside the 16:00-21:00
# peak (PEAK_GUARD), so a 200 from the mock rig or that 409 both pass; a 403 (OpenShell) fails.
expect_rig() {  # usage: expect_rig "label" "<output starting with code>"
  case "${2%% *}" in
    409) expect "$1 (peak: the bridge says no)" 409 "$2" 'is peak';;
    *)   expect "$1" 200 "$2" '"mock": true';;
  esac
}
summary() { echo "---- $PASS passed, $FAIL failed${SKIP:+, $SKIP skipped}"; rm -f "$ST/testing"; [ "$FAIL" = 0 ]; }
B=http://host.openshell.internal:8787
