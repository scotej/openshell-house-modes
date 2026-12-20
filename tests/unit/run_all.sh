#!/usr/bin/env bash
# Runs every offline unit suite in tests/unit and prints one PASS / FAIL / SKIP line each.
#   usage: tests/unit/run_all.sh [bin dir]          (default: the repo's bin/)
#          PYTHON=/path/to/python3 tests/unit/run_all.sh   (an interpreter with requirements.txt
#                                                            installed also runs t_ac's live part)
# Each suite runs in a clean environment (no keys, HOUSE_MOCK=1), with temp state, scratch
# ports 18000-19999 only, and stubs in place of openshell, nemoclaw and systemctl. Exit 0 only
# if nothing failed. A failing suite's last lines are shown; its full log is kept.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
BIN="$(cd "${1:-$HERE/../../bin}" 2>/dev/null && pwd)" || { echo "no such bin dir: ${1:-}"; exit 2; }
PY="${PYTHON:-python3}"
case "$BIN/" in
  /opt/house/*|/var/lib/house/*|/var/log/house/*|/etc/house/*) echo "refusing: $BIN is the live install"; exit 2;;
esac
[ -f "$BIN/house-bridge.py" ] || { echo "$BIN is not a bin dir (no house-bridge.py)"; exit 2; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/house-unit-run.XXXXXX")"
mkdir -p "$WORK/stubs" "$WORK/logs"
for tool in openshell nemoclaw systemctl sudo; do
  printf '#!/bin/sh\necho "%s $*" >> "%s/stubs/called.log"\necho "unit test: %s is stubbed out" >&2\nexit 97\n' \
    "$tool" "$WORK" "$tool" > "$WORK/stubs/$tool"
  chmod +x "$WORK/stubs/$tool"
done

echo "unit suites: bin=$BIN python=$("$PY" -c 'import sys; print(sys.version.split()[0])')"
pass=0 fail=0 skip=0
for t in "$HERE"/t_*.py; do
  name="$(basename "$t")"
  arg="$BIN"
  [ "$name" = t_battery_paths.py ] && arg="$BIN/house-bridge.py"     # takes the bridge file
  log="$WORK/logs/${name%.py}.log"
  start=$(date +%s)
  env -i PATH="$WORK/stubs:$PATH" HOME="${HOME:-/tmp}" LANG=C.UTF-8 TZ="${TZ:-UTC}" \
      TMPDIR="${TMPDIR:-/tmp}" PYTHONDONTWRITEBYTECODE=1 HOUSE_MOCK=1 MAIL_MOCK=1 FALCON_MOCK=1 \
      timeout 600 "$PY" "$t" "$arg" > "$log" 2>&1 < /dev/null
  rc=$?
  secs=$(( $(date +%s) - start ))
  checks=$(grep -cE '^(PASS|ok  ) ' "$log")
  case $rc in
    0)  pass=$((pass + 1)); printf 'PASS  %-22s %3d checks  %3ds\n' "$name" "$checks" "$secs";;
    77) skip=$((skip + 1)); printf 'SKIP  %-22s %3d checks  %3ds  (%s)\n' "$name" "$checks" "$secs" "$(grep -m1 '^SKIP' "$log" | cut -c6-)";;
    *)  fail=$((fail + 1)); printf 'FAIL  %-22s %3d checks  %3ds  exit %d\n' "$name" "$checks" "$secs" "$rc"
        grep -E '^(FAIL|Traceback)' "$log" | head -n 5 | sed 's/^/        /'
        tail -n 3 "$log" | sed 's/^/        | /';;
  esac
done
if [ -s "$WORK/stubs/called.log" ]; then
  fail=$((fail + 1)); echo "FAIL  a suite ran a stubbed tool:"; sed 's/^/        /' "$WORK/stubs/called.log"
fi
echo "---- $pass passed, $fail failed, $skip skipped"
if [ "$fail" -eq 0 ]; then rm -rf "$WORK"; else echo "logs: $WORK/logs"; fi
[ "$fail" -eq 0 ]
