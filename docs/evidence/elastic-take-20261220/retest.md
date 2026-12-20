# Retest after the review fixes (20 Dec 2026, times UTC)

After the real run, a code review changed the watcher (`bin/elastic-lock.py`), the refusal rule
and `elastic/setup.py`. These changes ran against a fresh Elasticsearch and Kibana 9.6.0 in Docker,
on the free **Basic** licence (no trial), with **made-up records** indexed straight into the test
stack and the watcher pointed at a stand-in lockdown door on a scratch port. Nothing touched the
house. The stack was deleted afterwards.

## setup.py, on Basic

| Run | What it did |
|---|---|
| 1 | made the pipeline, the agent policy with Elastic Defend (endpoint package 9.6.2) and the two Custom Logs integrations, imported both rules, made the read key. Sample upload read back as off |
| 2 | after sample upload was turned back on through Fleet: "house-defend (house) exists: sample upload turned off again (checked)"; key file present, so no new key |
| 3 | key file deleted, as the docs say to: "an active house-elastic key exists already: keeping it" |
| 4 | `--new-key`: a new key, and the old one invalidated (it then got 401) |

The read key could read `.alerts-security.alerts-*`, got 403 on `logs-house.ocsf-default`, and saw
0 of its records through `logs-house.ocsf-*`.

## The refusal rule and the watcher

| Time | Input | Result |
|---|---|---|
| 10:42:41 | 3 refusals on port 8787 with `house_locked: true` | the rule ran at 10:43:55 and 10:44:55: no alert |
| 10:45:04 | 3 refusals on port 8787 with `house_locked: false` | alert at 10:45:55 with a count of 3 (the locked 3 not counted); the watcher's lock request at 10:46:00 |
| 10:46:13 | 130 malicious verdicts at once, mail ids m1 to m9 | the rule stopped at its cap of 100 alerts (Kibana raised no more for the other 30 in the next 5 minutes); 100 alerts on 91 distinct timestamps. The watcher read all 101 house alerts in the window across 2 pages and sent one lock request, carrying m1 |
| 10:46:45 to 10:51:46 | polls every 5 s, each re-reading the last 5 minutes, then a restart | no second lock request |

Watcher log:

```
10:42:28 elastic-lock: watching House: repeated OpenShell blocks, House: malicious mail attachment from 2026-12-20T10:42:28.622Z every 5 s
10:46:00 ALERT House: repeated OpenShell blocks (4b9c2a3ce5c7)
10:46:00 -> lockdown
10:46:00 lockdown answered 200
10:46:45 ALERT House: malicious mail attachment (...)      [100 lines, one per alert]
10:46:45 -> lockdown, mail m1
10:46:45 lockdown answered 200
10:51:46 elastic-lock: watching House: repeated OpenShell blocks, House: malicious mail attachment from 2026-12-20T10:46:40.301Z every 5 s
```

What the stand-in door received:

```
{"t": "10:46:00", "path": "/lockdown", "key_ok": true, "by": "elastic", "reason": "elastic: House: repeated OpenShell blocks"}
{"t": "10:46:45", "path": "/lockdown", "key_ok": true, "by": "elastic", "reason": "elastic: House: malicious mail attachment", "mail_id": "m1"}
```

Not rerun: Elastic Defend itself (no VM this time). The bridge's scan changes (the scan folder
checks, the score, test scans marked as tests, the note on "no detection") and the watcher
changes made after this retest (before sending a failed lockdown again it checks house-mode's
saved state, and it backs off; a window ahead of the clock is pulled back) have only run in
`tests/unit/t_elastic.py`.
