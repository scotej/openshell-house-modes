# The Elastic run, 20 Dec 2026

[Back to docs/elastic.md](../../elastic.md)

One real lock of the house by Elastic, plus the dry runs before it. Times are Melbourne (UTC+11)
unless a file says UTC.

## Set-up

All on one machine. Elasticsearch, Kibana and Fleet Server 9.6.0 ran in Docker on the 30-day
trial licence. The house host was an Ubuntu 24.04 VM with Elastic Agent 9.6.0 and Elastic Defend,
because the house machine itself runs the Falcon sensor. The VM ran the same `bin/mail-bridge.py`
with the built-in mock inbox and `SCANNER=elastic`. A second Elastic Agent shipped the house's real
`/var/log/house` read-only. `elastic/setup.py` made the agent policy, the two rules and the
read-only API key. The watcher, `bin/elastic-lock.py`, called the house's real lockdown door. The
test stack and VM were deleted afterwards.

## Timeline

| Time | Step | File |
|---|---|---|
| 20:43:00 | the VM's mail bridge writes the trap's attachment (`firmware-notice.com`, the EICAR test file) | `host-bridge.log` |
| 20:43:55 | Defend's "Malware Prevention Alert" is in Elasticsearch: file quarantined; the bridge records malicious (100), scanner elastic | `defend-alert.json`, `host-bridge.log` |
| 20:44:17 | the rule "House: malicious mail attachment" raises an alert, carrying mail id m3 | `house-rule-alert.json`, `kibana-alerts.png` |
| 20:44:20 | the watcher (polling every 10 s) calls the lockdown door: by elastic, mail m3 | `elastic-lock.log` |
| 20:44:48 | Vacation is loaded and the house is locked, credited to `elastic`; the rig is told to stop | `house-events.json`, `telegram-alerts.png` |
| 20:44:55 | the immune system detonates m3 in a throwaway sandbox: its 9 attack requests are all refused by OpenShell | `immune.log` |
| 20:45:37 | the vaccine is loaded: 9 deny rules | `house-events.json`, `immune.log` |
| 20:45:46 | the trial passes in 6.3 s: 6 of 9 got through Home's rules, 0 of 9 with the vaccine, 7 canaries through | `trial/summary.txt`, `telegram-alerts.png` |

The vaccine was cleared at 20:46:49 and the house unlocked to Home from the phone at 20:47:18.

Earlier writes in the same test stack give the scan timings in [docs/elastic.md](../../elastic.md):
Defend's alerts reached Elasticsearch 33.5, 35 and 36.5 s after the file was written (53 s in the
run above), and the bridge's full answer came 40 s after the write in an earlier /mail/scan of the trap (55 s above).

The detonation ran on Claude Opus 4.8: the API's server-side fallback took that turn from Opus 5.5
(`immune.log`, and `models` in the `vaccine` event).

## Files

- `host-bridge.log`: the VM's mail bridge (times UTC, the VM's clock), and the `malware_verdict`
  event it wrote (`time` is Unix ms).
- `defend-alert.json`: Defend's alert, as stored in `logs-endpoint.alerts-default` (selected
  fields). The file's hash is the EICAR test file's.
- `house-rule-alert.json`: the house rule's alert in `.alerts-security.alerts-default`.
- `elastic-lock.log`: the watcher's output.
- `house-events.json`: everything the house logged from the lock to the trial (`time` is Unix ms).
- `immune.log`: the immune run.
- `trial/`: the trial's policies, requests, responses and result, as the trial saved them. The
  CREATED column in `sandboxes*.txt` is UTC, and `t` in `stand-in-received.jsonl` is Unix time.
- `telegram-alerts.png`: the house's Telegram alerts as they arrived: the lock, the immune
  system's report, the trial, then the clear and the unlock.
- `kibana-alerts.png`, `kibana-rules.png`: Kibana's Alerts page for 09:42 to 09:48 UTC, and the
  rules page. The two alerts are the house rule's and "Malware Prevention Alert", which Elastic's
  built-in Endpoint Security rule copies from Defend. The watcher only acts on the house rules.
- `dry-runs.md`: the dry runs with made-up records before the real lock, and the refusal rule
  previewed over real records.
- `retest.md`: the watcher, refusal rule and `setup.py` changes made after a code review, retested
  on a fresh stack on the free Basic licence.
