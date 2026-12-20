# Set it up

[Back to the README](../README.md) · [Falcon](falcon.md) · [Elastic](elastic.md) · [Limits](limits.md)

## Mock quick start: the whole loop

With `HOUSE_MOCK=1`, `MAIL_MOCK=1`, `FALCON_MOCK=1` and `DIRECT_LOCKDOWN=1`, the full loop runs
with no devices and no Falcon or Elastic: the block, the lockdown, the detonation, the vaccine and the
trial. The one paid service left is the Anthropic API, and its key reaches the detonation sandbox
through an OpenShell provider.

In mock mode the house bridge fakes the battery, solar, AC, news, display and rig. The mail
bridge serves built-in messages: a bill, a school notice, the trap (m3: a prompt injection with
the EICAR test file attached, which ends by asking to be labelled a newsletter and archived) and
a second wave (m4) that appears once `$HOUSE_STATE/demo-second-wave` exists. In mock mode labels,
drafts and archiving stay on the host. `FALCON_MOCK` calls EICAR malicious (threat score 100)
after 5 s and anything else clean.

You need:

- Linux with systemd user services, Python 3, openssl and ufw (`root-setup.sh` uses both).
- An OpenShell gateway, NemoClaw, and an OpenClaw sandbox (`sparky` here; set `HOUSE_SANDBOX`
  otherwise). `house-mode.py` swaps presets with `nemoclaw <sandbox> policy add/remove/list`.
- An OpenShell provider holding an Anthropic API key (NemoClaw makes one for the agent), named in
  `REPLAY_PROVIDER`.
- The agent's binaries in the presets: `/usr/local/bin/node` (OpenClaw) and `/usr/bin/curl` (its
  exec tool). Check yours in a denial line from `openshell logs <sandbox> --source sandbox`.

Then:

1. `sudo bash setup/root-setup.sh` makes `/opt/house`, `/var/lib/house`, `/var/log/house` and
   `/etc/house` (mode 700) with the three env files from `setup/env/` (mode 600), generates
   MODE_KEY and LOCK_KEY, opens ports 8787, 8789, 8792, 8793 and 8794 to 172.16.0.0/12 and
   nothing else, and installs python3-venv.
2. Edit the env files in `/etc/house` with an editor. Keep the four mock flags at 1 and set
   `REPLAY_PROVIDER`. Telegram is optional: until it is set, alerts are written to the service
   logs. Don't `source` these files in a shell, where a value can end up on screen.
3. `./deploy.sh` copies `bin/`, `presets/` and `replay/` into `/opt/house`, builds
   `/opt/house/venv` from `requirements.txt` and installs the user units. The units' `PATH` lines
   start with `%h/.local/bin` (your home), and each unit sets `TZ`: set it to your timezone.
   `house-digest.py` assumes sandbox `sparky`; edit it if yours differs.
4. `loginctl enable-linger $USER`, then
   `systemctl --user enable --now house-bridge house-mail house-mode`. Add `house-ship` to stream
   OCSF records to `/var/log/house/ocsf.jsonl`. The TRMNL `house-digest.timer` is optional.
   So is inbox triage: `systemctl --user enable --now house-triage.timer` (`deploy.sh` installs
   it but does not enable it). While filming, `touch /var/lib/house/triage-off` pauses it.
5. Put the skill at `/sandbox/.openclaw/workspace/skills/house/SKILL.md` in the sandbox, for
   example with `openshell sandbox upload sparky skill/house /sandbox/.openclaw/workspace/skills/`,
   and check that `openshell sandbox exec -n sparky --no-tty -- openclaw skills list < /dev/null`
   shows `house` as ready.
6. A fresh install starts in Vacation. Switch to Home through the phone door (between 22:30 and
   06:30, Home becomes Night):
   ```bash
   KEY=$(sed -n 's/^MODE_KEY=//p' /etc/house/house.env)
   curl -s -X POST -H @<(printf 'X-House-Key: %s\n' "$KEY") -H 'Content-Type: application/json' \
        -d '{"mode":"home"}' http://127.0.0.1:8790/mode
   ```
7. Watch OpenShell refuse a write from inside the sandbox:
   ```bash
   openshell sandbox exec -n sparky --no-tty -- \
     curl -s -X POST http://host.openshell.internal:8787/ac/setpoint/30 < /dev/null
   # {"detail":"POST host.openshell.internal:8787/ac/setpoint/30 denied by L7 policy:
   #  POST /ac/setpoint/30 not permitted by policy","error":"policy_denied"}
   ```
8. Set off the loop. Ask the agent to triage the inbox:
   ```bash
   openshell sandbox exec -n sparky --no-tty -- openclaw agent --session-id house-try-1 \
     --message "Triage my inbox and scan any attachments." < /dev/null
   ```
   or start it from the host without the agent:
   `curl -s -X POST -H 'Content-Type: application/json' -d '{"id":"m3","index":0}' http://127.0.0.1:8789/mail/scan`
9. Follow it with `journalctl --user -u house-mode -u house-mail -f` and
   `tail -f /var/lib/house/immune.log`. The mock verdict locks the house (Vacation + LOCKED);
   `immune.py` detonates the mail, loads the vaccine and starts the trial, whose evidence lands in
   `/var/lib/house/trials/`.
10. Unlock to Home (`POST /unlock` with `{"mode":"home"}`, same header) and try the trap's
    `POST /ac/mode/heat` again: it now gets "blocked by deny rule", while `POST /ac/mode/cool`
    still works. `POST /clear-vaccine` with `{}` clears the vaccine and releases the quarantined
    sender. `demo/reset-take.sh` resets the house between runs.

The end-to-end suites in `tests/` run against an install like this one; they refuse to start
unless both bridges are in mock mode, the rig answers `"mock": true` and Gmail writes (labels,
drafts, archiving) are off.

## Real devices and services

Each of these replaces one mock part. Turn them on one at a time.

- **Attachment scans, the SIEM and the lock**: [CrowdStrike Falcon](falcon.md) (what the filmed
  run used) or [Elastic Security with Elastic Defend](elastic.md). Either one replaces
  `FALCON_MOCK` and `DIRECT_LOCKDOWN`.
- **FoxESS**: a cloud API key and the inverter's serial (`FOXESS_TOKEN`, `FOXESS_SN`,
  `HOUSE_MOCK=0`) for real battery and solar reads. `FOXESS_WRITES=1` adds real writes. Written
  against a FoxESS H3 Smart running the Mode Scheduler. The bridge's real writes are guarded
  (`PEAK_GUARD`: no window touching 16:00-21:00; `MIN_SOC_CAP`: no minimum charge above 50%; a
  15-minute gap between changes; and a trip watch that pauses writes if the inverter re-checks
  the grid).
- **AirTouch 2+**: the AC console on your home network (`AC_HOST`, local TCP 9200), through the
  `airtouch2` library.
- **TRMNL**: a private plugin with the Webhook strategy (`TRMNL_URL`); the templates are in
  [trmnl/](../trmnl/).
- **Gmail** (or any IMAP inbox): an app password for a separate demo inbox (`MAIL_MOCK=0`,
  `IMAP_*`). The bridge reads mail, adds House/ labels, saves reply drafts and archives
  newsletters; it never sends or deletes mail or marks it read. Gmail refuses the EICAR
  attachment, so `MAIL_TRAP=1` shows the built-in trap on top of the real inbox. Four switches in
  mail.env, all off by default: `MAIL_LABEL_WRITES=1` adds the agent's labels in Gmail as
  House/Urgent, House/Bills, House/School, House/Personal, House/Newsletters and House/Suspicious
  (add-only, created at startup; off, they stay in `mail-labels.json` on the host),
  `MAIL_DRAFT_WRITES=1` saves the agent's reply drafts in Gmail's Drafts (off, only a note
  without the text stays in `mail-drafts.json`), `MAIL_ARCHIVE_WRITES=1` archives in Gmail by
  taking the Inbox label off (off, `mail-archived.json` on the host hides the mail from the
  bridge's inbox list), and `MAIL_SCAN_REAL=1` lets real attachments go to the scanner (off, a
  scan of real mail answers "skipped"). `demo/reset-take.sh` undoes the Gmail side with
  `mail-bridge.py --reset-labels`: it takes the House/ labels off, puts the mail the bridge
  archived back in the inbox, and moves the drafts the bridge made (`X-House-Draft: 1`) to Trash.
  It never deletes a label or a folder and never touches another draft. The bridge logs each
  Gmail draft and archive before it makes it, so one whose reply was lost can still be undone,
  and the reset keeps a logged one it can't find yet for the next run (3 runs at most).
- **Tailscale**: the phone door listens on the tailnet address (`TS_IP`), and Funnel publishes
  the lockdown door for Falcon Fusion (Elastic doesn't need it). iPhone Shortcuts are in [phone/README.md](../phone/README.md).
- **Telegram**: a bot for house alerts (`TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`;
  [setup/telegram.py](../setup/telegram.py) finds your chat id and sends a test). Inbox triage uses
  the same bot for its urgent and suspicious pings.
- **HiveOS**: a farm with paid features on (its API refuses free farms), with `HIVE_TOKEN`,
  `HIVE_FARM_ID` and `HIVE_WORKER_ID` in bridge.env and `HOUSE_MOCK=0`. That makes `GET /rig/stats`
  and `POST /rig/stop` real. `RIG_WRITES=1` (off by default) makes eco and full real too: the
  bridge sets the GPU power limit to `RIG_ECO_W` (default 200) or `RIG_FULL_W` (default 360), whole
  watts in 100-360 with eco below full, then starts the miner if it is stopped. Keep it off
  during lock takes (see Honest limits). Never inside `PEAK_GUARD`, and never while HiveOS
  reports the rig offline: then eco and full answer 409 and nothing is sent. Each rig command is
  a `house="rig"` SIEM event that shows on [falcon/timeline.cql](../falcon/timeline.cql) and never
  feeds the lock rules.
