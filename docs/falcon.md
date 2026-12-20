# CrowdStrike Falcon

[Back to the README](../README.md) · [Elastic instead](elastic.md) · [Mock setup](setup.md)

Falcon does three jobs here. Falcon Sandbox detonates mail attachments, Next-Gen SIEM watches
OpenShell's decisions, and a Fusion workflow locks the house when either looks like an attack.
OpenShell does the blocking either way: Falcon only decides when to lock. This is the setup the
[filmed run](runs.md#the-filmed-run-real-falcon-20-dec-2026) used.

You need a Falcon tenant with Falcon Sandbox (Falcon Intelligence), Next-Gen SIEM and Fusion
SOAR, and a Tailscale tailnet with Funnel. Start from a working [mock setup](setup.md); each step
below replaces one mock part, and you can stop after any of them.

## 1. Attachment verdicts: Falcon Sandbox

1. In the Falcon console, make an API client with the **Sandbox (Falcon Intelligence)** scope,
   read and write.
2. In `/etc/house/mail.env` set `FALCON_MOCK=0`, `FALCON_CLIENT_ID`, `FALCON_CLIENT_SECRET`,
   `FALCON_BASE` (your cloud's API URL, or `auto`) and `FALCON_ENV_ID` (160 is Windows 10,
   64-bit). Edit the file with an editor; don't `source` it in a shell, where a value can end up
   on screen.
3. `/opt/house/venv/bin/pip install crowdstrike-falconpy`
4. Check it, with the service's settings:

   ```bash
   systemd-run --user --quiet --wait --pipe -p EnvironmentFile=/etc/house/house.env \
     -p EnvironmentFile=/etc/house/mail.env /opt/house/venv/bin/python /opt/house/bin/mail-bridge.py --test-falcon
   ```

   It sends the EICAR test file once and prints the verdict. Here it came back malicious, threat
   score 100, in 63 s. The verdict is marked as a test, so it never locks the house.

Attachments of real mail are uploaded only with `MAIL_SCAN_REAL=1`. With it off, only the
planted trap and mock mail are scanned, and a scan of real mail answers "skipped".

## 2. OpenShell's decisions: Next-Gen SIEM

1. **Data onboarding**: add an HEC / HTTP Event Data connector, and note its API URL and key.
2. Install the Falcon LogScale Collector on the house host and use
   [falcon/collector.yaml.example](../falcon/collector.yaml.example) as
   `/etc/humio-log-collector/config.yaml`. The URL is the connector's API URL without
   `/services/collector`. It ships `/var/log/house/ocsf.jsonl` (OpenShell's own records, which
   `house-ship` streams out of the sandbox) and `/var/log/house/house.jsonl` (the house's events).
3. **Parsers**: create `openshell-ocsf` from [falcon/parser.yaml](../falcon/parser.yaml). Paste
   only the CQL under `script: |`, and add every `tagFields` entry under "Fields to tag", or
   `#event.module = "openshell"` matches nothing. Test it with
   [falcon/sample-events.jsonl](../falcon/sample-events.jsonl).
4. Check it: [falcon/timeline.cql](../falcon/timeline.cql) in Advanced event search shows mode
   changes, refusals, verdicts and vaccines on one timeline.

## 3. Locking the house: two rules and a workflow

1. Create two correlation rules:
   [falcon/correlation-rule.cql](../falcon/correlation-rule.cql) ("House: repeated OpenShell
   blocks", 2 or more refusals on the house port) and
   [falcon/malware-verdict-rule.cql](../falcon/malware-verdict-rule.cql) ("House: malicious mail
   attachment"). Both: frequency 5 min, window 5 min, time Ingested, trigger Summary, severity
   High. Keep the window equal to the frequency. With a 10-minute window each event is seen by
   two runs, and in testing the second detection locked the house again 3.5 minutes after it was
   unlocked.
2. Publish the lockdown door, and nothing else: `sudo tailscale funnel --bg 8791`, then
   `tailscale funnel status` for the URL. Port 8791 answers only with the `X-House-Lock` key, and
   `/lockdown` can only tighten the house.
3. **Fusion SOAR > Workflows**, from scratch:
   - Trigger: **Detection > NG-SIEM Detection**, with a condition that the detection name is one
     of the two rule names.
   - Action: **Cloud HTTP Request**, `POST https://<your host>.<your tailnet>.ts.net/lockdown`,
     body `{"reason": "falcon"}`. Put the key in an API-key authentication config, header
     `X-House-Lock`, value `LOCK_KEY` from `/etc/house/house.env`, so Falcon stores it rather
     than the workflow. The door answers with a JSON object, which Fusion needs; click Test,
     then Generate schema.
   - Publish it and turn it on.
4. In `/etc/house/mail.env` set `DIRECT_LOCKDOWN=0`, so the mail bridge no longer locks the house
   itself, and restart `house-mail`.

The rule fires when it next runs, up to 5 minutes after the event, and the switch to Vacation
takes up to about 40 s more. In the filmed run the verdict came at 12:22:08, Fusion called
/lockdown at 12:26:36 and the house was locked at 12:27:17.

Correlation rules have an end date in the console. Check it, or the house quietly stops locking
on the day they expire.

## 4. Optional: the Falcon sensor

The Falcon sensor on the house host watches the whole build from outside the sandbox: OpenShell
guards the agent from inside, the sensor guards the machine. Sensor 8.13 ran here on Ubuntu 26.04
(kernel 7.0) with the user-mode eBPF backend, beside OpenShell's sandboxes, without changes to
either.
