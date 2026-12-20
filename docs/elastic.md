# Elastic Security and Elastic Defend

[Back to the README](../README.md) · [Falcon instead](falcon.md) · [Mock setup](setup.md)

Elastic does the same three jobs Falcon does. Elastic Defend judges mail attachments, two Elastic
Security detection rules watch OpenShell's refusals and the attachment verdicts, and a small
watcher on the house host locks the house when either rule raises an alert. OpenShell does the blocking either way: Elastic only
decides when to lock.

It needs no public URL and no paid connector. The watcher, `bin/elastic-lock.py`, reads the alerts
with a read-only API key and calls the lockdown door on 127.0.0.1, so the Tailscale Funnel the
Falcon setup uses isn't needed. Elastic's licence checks put everything used here on the free
Basic licence (Defend's malware protection, both rule types, API keys). The end-to-end run used
the 30-day trial; the retest ran the rules, the watcher and `setup.py`, Defend's policy included,
on Basic.

## What you need

- An Elastic Stack 9.5 or later with Kibana and a Fleet Server. Elastic Cloud has Fleet Server
  built in. Self-managed works too: I tested 9.6.0 in Docker.
- A house host that Elastic supports for Defend. Its support matrix lists Defend 9.6 on Ubuntu
  24.04 but not 26.04 yet, so check it for your distribution. Defend can't run in a container.
- Only one endpoint security product on that host. Defend and another EDR (the Falcon sensor, say)
  both watch every file write, so pick one, or set up exclusions on both sides first.
- A working [mock setup](setup.md). Each step below replaces one mock part.

## 1. Run the setup script

```bash
python3 elastic/setup.py --es https://YOUR-ES:9200 --kibana https://YOUR-KIBANA:5601
```

Add `--ca http_ca.crt` for a self-signed stack. It asks for the `elastic` user's password
(`ELASTIC_USERNAME` picks another user that can manage Fleet, rules and API keys; the rules run as
that user). It makes:

- the ingest pipeline `house-jsonl`, which takes `@timestamp` from each record's own `time`, so
  old lines shipped late never look like a fresh attack;
- a Fleet agent policy `house` with **Elastic Defend** (NGAV preset: malware protection in prevent
  mode, scanning files as they are written; uploading malware samples to Elastic turned off,
  because these are your mail attachments) and two **Custom Logs** integrations that ship
  `/var/log/house/ocsf.jsonl` (OpenShell's records) and `/var/log/house/house.jsonl` (the house's
  events). `--no-defend` leaves Defend out;
- the two detection rules in [elastic/rules.ndjson](../elastic/rules.ndjson), enabled, running
  every minute:
  - **House: repeated OpenShell blocks**: 2 or more refusals on the house port (8787) within
    5 minutes, while the house isn't already locked. Only that port counts, so the base policy's
    routine refusals never lock the house.
  - **House: malicious mail attachment**: the scanner judged an attachment malicious.

  Events a test suite causes carry `house_test` and never count;
- an API key that can only read the alert indices, written to `elastic-house.key` (mode 600).

At the end it prints the command that installs Elastic Agent on the house host.

You can run it again. It adds the agent policy and its integrations only if they are missing, and
turns Defend's sample upload back off if someone turned it on. It rewrites the ingest pipeline and
the two rules, so edits you made to those rules in Kibana are undone. It keeps an active read key;
`--new-key` makes a new one and invalidates the old.

## 2. Install Elastic Agent on the house host

Download the Linux tar.gz from [elastic.co/downloads/elastic-agent](https://www.elastic.co/downloads/elastic-agent),
unpack it and run the printed command from its folder:

```bash
sudo ./elastic-agent install --url=https://YOUR-FLEET:8220 --enrollment-token=TOKEN
```

In Fleet the agent should show **Healthy**, and Defend should report that it applied the policy.

## 3. Settings

With an editor (don't `source` these files in a shell, where a value can end up on screen):

- `/etc/house/house.env`: `ELASTIC_URL` (Elasticsearch), the `ELASTIC_API_KEY=` line from
  `elastic-house.key` (then delete that file), and `ELASTIC_CA` for a self-signed stack.
- `/etc/house/mail.env`: `SCANNER=elastic`, `FALCON_MOCK=0` and `DIRECT_LOCKDOWN=0` (the rules
  lock the house now).

Then `./deploy.sh restart` and start the watcher:

```bash
systemctl --user enable --now house-elastic.service
journalctl --user -u house-elastic -f      # "watching House: repeated OpenShell blocks, ..."
```

## 4. Check it

```bash
systemd-run --user --quiet --wait --pipe -p EnvironmentFile=/etc/house/house.env \
  -p EnvironmentFile=/etc/house/mail.env /opt/house/venv/bin/python /opt/house/bin/mail-bridge.py --test-scan
```

This runs the bridge with the service's settings. It writes the EICAR test file into
`/var/lib/house/scan`, waits for Defend's alert and prints the verdict, `malicious (100) by
elastic`, 40 to 55 s later. The verdict is marked as a test, so no rule acts on it and it
never locks the house. "no detection" means Defend didn't scan the file or its alert never reached
Elasticsearch: check the agent in Fleet.

## How a scan works

The mail bridge writes the attachment to `/var/lib/house/scan` (0600, in a 0700 folder that
must belong to the bridge's user, never executable). Defend scans files as they are written, so
it raises an alert on the file and, in prevent mode, moves it to `.equarantine` at the root of
that filesystem (`/.equarantine` in the test VM). The bridge looks up the alert on that exact path
and hash in `logs-endpoint.alerts-*`. In testing Defend flagged each file as it was written, and
its alert reached Elasticsearch about 35 to 53 s later. No alert within
`ELASTIC_SCAN_WAIT` (180 s) is recorded as "no detection", never "clean": Defend only reports
what it finds. Either way the bridge deletes the file.

Either answer becomes the same `malware_verdict` event Falcon's verdicts make, with
`scanner: elastic`, so the rest of the loop is unchanged.

## The real run, 20 Dec 2026

Everything ran on one machine (sparky). The house machine runs the Falcon sensor, so Defend went
into an Ubuntu 24.04 VM with its own copy of the mail bridge, playing the house host. Elasticsearch,
Kibana and Fleet Server 9.6.0 ran in Docker. A second Elastic Agent shipped the house's real logs
read-only. `elastic/setup.py` made the policy, rules and key. The lock went to the real house.

| Melbourne time | Step |
|---|---|
| 20:43:00 | the VM's mail bridge writes the trap's attachment for Defend |
| 20:43:55 | Defend's alert is in Elasticsearch; the verdict is malicious (100) |
| 20:44:17 | "House: malicious mail attachment" raises an alert |
| 20:44:20 | the watcher (polling every 10 s in this run) calls the lockdown door, naming mail m3 |
| 20:44:48 | Vacation is loaded and the house is locked, credited to `elastic` |
| 20:45:37 | the vaccine is loaded: 9 deny rules from the replayed mail |
| 20:45:46 | the trial passes in 6.3 s: 6 of 9 attack requests got through Home's rules, 0 of 9 with the vaccine, all 7 canaries through |

1 min 48 s from the attachment to the lock. In the [filmed Falcon run](runs.md#the-filmed-run-real-falcon-20-dec-2026)
the same step took 6 min 16 s, most of it waiting for the 5-minute rule schedule. The Telegram
alerts came as it happened (the screenshot is in the evidence). I cleared the vaccine at 20:46:49
and unlocked the house to Home from my phone at 20:47:18.

The refusal rule was tested with made-up refusals in the test stack, with the watcher pointed at
a stand-in door: one alert per burst, no repeat while the burst stayed in the window, and the lock
request a minute after the refusals. After a code review I changed the watcher, the refusal rule
and `setup.py`, and retested those changes on a fresh 9.6.0 stack on the free Basic licence
([retest.md](evidence/elastic-take-20261220/retest.md)): refusals made while the house is locked
raise no alert, 100 alerts at once make one lock request, and re-running `setup.py` repairs
sample upload and keeps the read key. The mail bridge's scan changes since the run, and the
watcher's later handling of a lockdown that fails or times out, have only run in the unit tests. Kibana's rule preview over the real records of 19 Dec raised
one alert for each of that afternoon's two real bursts. Logs, alerts and screenshots:
[evidence/elastic-take-20261220](evidence/elastic-take-20261220/README.md).

## Falcon and Elastic, side by side

- **Attachments**: Falcon Sandbox runs the file in a Windows sandbox in CrowdStrike's cloud and
  keeps it off the house's disk. Defend scans it on the house host with signatures and, for Linux
  programs, a machine-learning model. Defend probably won't flag a malicious PDF, Office file or
  zip unless a signature matches; Falcon Sandbox would detonate it.
- **Locking**: Falcon needs a Fusion workflow and a public URL (Tailscale Funnel). Elastic needs
  neither: the watcher polls every 15 s (`ELASTIC_POLL` in house.env changes it).
- **Speed**: rules every minute instead of every 5, and no detonation.
- **What you can mix**: the attachment rule only reads `malware_verdict` events, so Falcon
  Sandbox verdicts can feed the Elastic rules (`SCANNER=falcon`, `setup.py --no-defend`). I
  haven't run that mix.

## Limits

- Elastic Agent owns the `event` field, so in Elastic the rig records lose their
  `event: rig_command` tag (they still carry `house: rig`). The lock rules don't read it.
- Tested once end to end, with Defend in a VM on the same machine, then the watcher, refusal rule
  and `setup.py` changes again without Defend (see above); the bridge's scan changes and the
  watcher's retry changes since have only run in the unit tests. Defend running beside the Falcon sensor on one host was not tried.
- Kibana's rules stop at 100 alerts a run, and in the retest the attachment rule raised none for
  the 30 verdicts left over. One alert is enough to lock the house, so this only shortens the list.
- If Defend stops scanning, or its alerts stop reaching Elasticsearch, every attachment comes
  back "no detection" after 180 s, the same answer as a file Defend found nothing in. Keep an eye
  on the agent's health in Fleet.
- The watcher ran from the command line with `ELASTIC_POLL=10`; the service polls every 15 s. The
  unit file itself passes `systemd-analyze verify` but hasn't run.
