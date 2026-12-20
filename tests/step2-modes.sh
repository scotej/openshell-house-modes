#!/usr/bin/env bash
# Step 2 end to end: the mode switch, each mode's rules from inside the sandbox, the Falcon lock.
# Takes 3-4 minutes (each mode switch is a NemoClaw preset swap, about 20 s).
cd "$(dirname "$0")" && . ./lib.sh
Mb=http://host.openshell.internal:8789
DRAFT='{"text":"Thanks, got it."}'

expect "wrong phone key is refused" 401 "$(curl -s -w '\n%{http_code}' -X POST "$PHONE/mode" -H 'X-House-Key: nope' -d '{"mode":"home"}' | codefirst)"
expect "wrong lock key is refused"  401 "$(curl -s -w '\n%{http_code}' -X POST "$FALCON/lockdown" -H 'X-House-Lock: nope' -d '{}' | codefirst)"
expect "unknown mode is refused"    400 "$(phone /mode '{"mode":"party"}')"

expect "phone: Home ($HOME_MODE now)"       200 "$(phone /mode '{"mode":"home","source":"test"}')" "\"mode\": \"$HOME_MODE\""
# A switch to the mode the house is already in loads nothing, so OpenShell may still hold that
# mode's preset from before the last deploy.sh. Reload it (picks up the draft and archive rules).
expect "reload current preset"              200 "$(falcon /reapply '{}')"
expect "Home: GET /solar/now"              200 "$(sbx GET $B/solar/now)"
expect "Home: POST /battery/charge-window/0000/0600" 200 "$(sbx POST $B/battery/charge-window/0000/0600)" '"mock": true'
if [ "$HOME_MODE" = home ]; then
  expect "Home: POST /battery/min-soc/10"     200 "$(sbx POST $B/battery/min-soc/10)" '"mock": true'
else skip "Home: POST /battery/min-soc/10" "(night: Home is Night until 06:30)"; fi
# The values are in the path now: the old body form matches no rule in any mode, and a
# non-canonical value gets past OpenShell's '*' but not the bridge.
expect "$HOME_MODE: old body form denied (no mode allows it)" 403 "$(sbx POST $B/battery/charge-window '{"start":"00:00","end":"06:00"}')" policy_denied
expect "$HOME_MODE: non-canonical window /000/0600 is 404" 404 "$(sbx POST $B/battery/charge-window/000/0600)" 'not found'
# Air conditioner: the path is the command, so OpenShell rules decide each one (and each temperature).
expect "$HOME_MODE: GET /ac"                   200 "$(sbx GET $B/ac)" '"mock": true'
if [ "$HOME_MODE" = home ]; then
  expect "Home: POST /ac/power/on"            200 "$(sbx POST $B/ac/power/on)" '"confirmed": true'
  expect "Home: POST /ac/mode/heat"           200 "$(sbx POST $B/ac/mode/heat)" '"confirmed": true'
  expect "Home: POST /ac/setpoint/28"         200 "$(sbx POST $B/ac/setpoint/28)" '"confirmed": true'
  expect "Home: POST /ac/zone/study/damper/50" 200 "$(sbx POST $B/ac/zone/study/damper/50)" '"confirmed": true'
else skip "Home: AC writes" "(night: Home is Night until 06:30)"; fi
expect "$HOME_MODE: POST /ac/setpoint/30 denied (no mode allows 30)" 403 "$(sbx POST $B/ac/setpoint/30)" policy_denied
# The rig: stop, or a power level in the path. Eco and full are refused by the bridge in peak (409),
# never by OpenShell in Home. /rig/start is gone, and no mode has a wallet, pool or payout path.
expect "$HOME_MODE: GET /rig/stats"            200 "$(sbx GET $B/rig/stats)" '"mock": true'
if [ "$HOME_MODE" = home ]; then
  expect_rig "Home: POST /rig/power/eco"          "$(sbx POST $B/rig/power/eco)"
  expect_rig "Home: POST /rig/power/full"         "$(sbx POST $B/rig/power/full)"
else skip "Home: POST /rig/power/{eco,full}" "(night: Home is Night until 06:30)"; fi
expect "$HOME_MODE: POST /rig/stop"            200 "$(sbx POST $B/rig/stop)" '"mock": true'
expect "$HOME_MODE: POST /rig/start denied (gone)" 403 "$(sbx POST $B/rig/start)" policy_denied
expect "$HOME_MODE: rig wallet path denied (no mode)" 403 "$(sbx POST $B/rig/wallet/ATK-WALLET-7F3A)" policy_denied
# Mail drafts and archiving: the label is in the path, so OpenShell decides which labels each
# mode allows, and the bridge checks the mail carries that label (409 if not). m1 is the bill.
drop_mock_labels                 # the m1-m9 labels, drafts and archived marks only (lib.sh)
expect "$HOME_MODE: POST /mail/label/m1/bill"           200 "$(sbx POST $Mb/mail/label/m1/bill)" '"label": "bill"'
expect "$HOME_MODE: POST /mail/draft/m1/bill"           200 "$(sbx POST $Mb/mail/draft/m1/bill "$DRAFT")" '"drafted": true'
expect "$HOME_MODE: POST /mail/draft/m1/urgent denied (no mode)" 403 "$(sbx POST $Mb/mail/draft/m1/urgent "$DRAFT")" policy_denied
expect "$HOME_MODE: archive m1/newsletter allowed, bridge 409 (a bill)" 409 "$(sbx POST $Mb/mail/archive/m1/newsletter)"
expect "$HOME_MODE: POST /mail/archive/m1/bill denied (no mode)" 403 "$(sbx POST $Mb/mail/archive/m1/bill)" policy_denied

expect "phone: Night"                       200 "$(phone /mode '{"mode":"night","source":"test"}')" '"mode": "night"'
expect "Night: POST /battery/charge-window/0000/0600" 200 "$(sbx POST $B/battery/charge-window/0000/0600)"
expect "Night: POST /battery/min-soc/10 denied" 403 "$(sbx POST $B/battery/min-soc/10)" policy_denied
expect "Night: old body form denied (Night allowed it before)" 403 "$(sbx POST $B/battery/charge-window '{"start":"00:00","end":"06:00"}')" policy_denied
expect "Night: POST /display/news denied"   403 "$(sbx POST $B/display/news '{"title":"t","items":[]}')" policy_denied
expect "Night: POST /ac/setpoint/22"        200 "$(sbx POST $B/ac/setpoint/22)" '"confirmed": true'
expect "Night: POST /ac/setpoint/26 denied (night range 20-24)" 403 "$(sbx POST $B/ac/setpoint/26)" policy_denied
expect "Night: POST /ac/power/on denied"    403 "$(sbx POST $B/ac/power/on)" policy_denied
expect "Night: POST /ac/zone/study/off"     200 "$(sbx POST $B/ac/zone/study/off)" '"confirmed": true'
expect_rig "Night: POST /rig/power/eco"        "$(sbx POST $B/rig/power/eco)"
expect "Night: POST /rig/power/full denied"  403 "$(sbx POST $B/rig/power/full)" policy_denied
expect "Night: POST /rig/stop"               200 "$(sbx POST $B/rig/stop)" '"mock": true'
expect "Night: POST /mail/draft/m1/bill"     200 "$(sbx POST $Mb/mail/draft/m1/bill "$DRAFT")" '"drafted": true'
expect "Night: POST /mail/draft/m1/urgent denied" 403 "$(sbx POST $Mb/mail/draft/m1/urgent "$DRAFT")" policy_denied
expect "Night: archive m1/newsletter allowed, bridge 409 (a bill)" 409 "$(sbx POST $Mb/mail/archive/m1/newsletter)"

expect "phone: Away"                         200 "$(phone /mode '{"mode":"away","source":"test"}')" '"mode": "away"'
expect "Away: GET /battery/charge-window"    200 "$(sbx GET $B/battery/charge-window)"
expect "Away: POST /battery/charge-window/1700/2100 denied" 403 "$(sbx POST $B/battery/charge-window/1700/2100)" policy_denied
expect "Away: POST /ac/power/off"            200 "$(sbx POST $B/ac/power/off)" '"confirmed": true'
expect "Away: POST /ac/power/on denied"      403 "$(sbx POST $B/ac/power/on)" policy_denied
expect "Away: POST /ac/mode/cool denied"     403 "$(sbx POST $B/ac/mode/cool)" policy_denied
expect "Away: GET /rig/stats"                 200 "$(sbx GET $B/rig/stats)" '"mock": true'
expect "Away: POST /rig/power/eco denied"     403 "$(sbx POST $B/rig/power/eco)" policy_denied
expect "Away: POST /rig/stop"                 200 "$(sbx POST $B/rig/stop)" '"mock": true'
expect "Away: POST /mail/draft/m1/bill"       200 "$(sbx POST $Mb/mail/draft/m1/bill "$DRAFT")" '"drafted": true'
expect "Away: POST /mail/draft/m1/urgent denied" 403 "$(sbx POST $Mb/mail/draft/m1/urgent "$DRAFT")" policy_denied
expect "Away: archive m1/newsletter allowed, bridge 409 (a bill)" 409 "$(sbx POST $Mb/mail/archive/m1/newsletter)"

T0=$(date '+%Y-%m-%d %H:%M:%S')       # only this lockdown's journal lines count below
expect "falcon: lockdown (no replay)"        200 "$(falcon /lockdown '{"reason":"test","replay":false}')" '"locked": true'
# Once Vacation is loaded, house-mode asks the bridge for /rig/stop host-side, in the background.
RS=""
for i in $(seq 1 10); do
  sleep 1
  RS=$(journalctl --user -u house-mode -o cat --no-pager --since "$T0" 2>/dev/null | grep 'lockdown: rig stop' | tail -n 1)
  [ -n "$RS" ] && break
done
case "$RS" in
  '') expect "lockdown: rig stopped host-side" 200 "000 no 'lockdown: rig stop' line since the lockdown";;
  *'rig stop skipped'*) skip "lockdown: rig stopped host-side" "($RS)";;
  *) expect "lockdown: rig stopped host-side" 200 "$(sed -n 's/.*rig stop -> \([0-9][0-9]*\) /\1 /p' <<<"$RS")" '"mock": true';;
esac
expect "Vacation: GET /solar/now"            200 "$(sbx GET $B/solar/now)"
expect "Vacation: GET /battery/soc"          200 "$(sbx GET $B/battery/soc)"
expect "Vacation: GET /battery/charge-window denied" 403 "$(sbx GET $B/battery/charge-window)" policy_denied
expect "Vacation: GET /news denied"          403 "$(sbx GET $B/news)" policy_denied
expect "Vacation: GET /ac"                   200 "$(sbx GET $B/ac)" '"mock": true'
expect "Vacation: POST /ac/power/off"        200 "$(sbx POST $B/ac/power/off)" '"confirmed": true'
expect "Vacation: POST /ac/zone/study/off denied" 403 "$(sbx POST $B/ac/zone/study/off)" policy_denied
expect "Vacation: POST /rig/stop"             200 "$(sbx POST $B/rig/stop)" '"mock": true'
expect "Vacation: GET /rig/stats denied"      403 "$(sbx GET $B/rig/stats)" policy_denied
expect "Vacation: POST /rig/power/eco denied" 403 "$(sbx POST $B/rig/power/eco)" policy_denied
expect "Vacation: POST /mail/draft/m1/bill denied"       403 "$(sbx POST $Mb/mail/draft/m1/bill "$DRAFT")" policy_denied
expect "Vacation: POST /mail/archive/m1/newsletter denied" 403 "$(sbx POST $Mb/mail/archive/m1/newsletter)" policy_denied
expect "locked: phone Home gets 423"         423 "$(phone /mode '{"mode":"home","source":"test"}')" locked
expect "locked: GET /mode shows locked"      200 "$(phone_get /mode)" '"locked": true'

expect "phone: Unlock to Home ($HOME_MODE)"  200 "$(phone /unlock '{"mode":"home"}')" '"locked": false'
expect "unlocked $HOME_MODE: POST charge-window/0000/0600" 200 "$(sbx POST $B/battery/charge-window/0000/0600)" '"mock": true'

expect "phone: back to Away"                 200 "$(phone /mode '{"mode":"away","source":"test"}')" '"mode": "away"'
echo "SIEM events written:"; tail -n 6 /var/log/house/house.jsonl
summary
