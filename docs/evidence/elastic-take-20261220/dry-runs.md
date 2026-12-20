# Dry runs before the real lock (20 Dec 2026, times UTC)

These used **made-up records**, indexed straight into the throwaway test Elasticsearch (never into
the house's own logs, so Falcon never saw them). The watcher posted to a stand-in lockdown door
on a scratch port that only recorded what it got. Nothing locked.

| Test | Input | Result |
|---|---|---|
| Refusal rule + watcher | 3 made-up OpenShell refusals on port 8787 at 09:30:43 | threshold alert 09:31:35 (count 3); watcher POST /lockdown 09:31:44, `by: elastic` |
| Repeat alerts | the same 3 refusals stayed inside the rule's 5-minute window for 4 more runs (09:32:35 to 09:35:35) | no second alert (Kibana's threshold rule excludes events it already alerted on) |
| Verdict rule + watcher | 1 made-up `malware_verdict` (malicious, mail m3) at 09:35:21 | query alert, watcher POST 09:36:25 with `mail_id: m3` |

The made-up records were deleted afterwards.

## The refusal rule on real records

Elastic Agent shipped the house's real `/var/log/house/ocsf.jsonl` (32,326 OpenShell records,
18 to 20 Dec) into the test stack. 118 of them are real refusals on port 8787 that no test caused.
Kibana's rule preview ran the refusal rule over 19 Dec 14:40 to 15:40 Melbourne and raised two
alerts: 15:13:49 (4 refusals) and 15:20:38 (3 refusals), one for each burst that afternoon.
