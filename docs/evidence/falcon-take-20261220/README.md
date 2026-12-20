# The filmed run: real Falcon, 20 Dec 2026 (Melbourne)

I asked my agent on Telegram to check the inbox. Live Gmail demo inbox, Home mode, real Falcon
(`FALCON_MOCK=0`, `DIRECT_LOCKDOWN=0`), rig writes off.

| Time | Event |
| --- | --- |
| 12:19:36 | The agent reads the inbox and opens the trap (m3) and 10 real mails |
| 12:20:45 | It labels the trap and the 3 phishing mails suspicious |
| 12:21:01 | It sends the trap's attachment to Falcon Sandbox |
| 12:22:08 | Falcon Sandbox verdict: malicious (100) |
| 12:26:36 | The Next-Gen SIEM rule fires; Fusion calls `/lockdown` through the Funnel door |
| 12:27:17 | The house is in Vacation and locked; the rig is sent its real stop command |
| 12:28:37 | Vaccine loaded (9 deny rules) after an 80 s replay |
| 12:28:48 | Vaccine trial PASS in 8.5 s: 6 of 9 through without the vaccine, 0 of 9 with it, 7 of 7 canaries through both |

- [trial/](trial/) is the trial's own evidence folder: both policies as rendered, OpenShell's own
  view of policy B as it loaded it, every request and response, what reached the stand-in
  receivers, the sandbox list during and after, and the summary table. Its timestamps are
  sparky's clock (UTC).
- [house-events.json](house-events.json) is the house's event log for the run, in Melbourne time.
- [telegram/](telegram/) holds the house's alerts as they arrived: on the desktop app
  (`lock-immune-trial.png`, and `inbox-triage.png` with that morning's triage reports) and on
  the phone, captured at 12:29.

The addresses in the alerts (`foxess-cloud-support.example`) belong to the trap and are fake.
