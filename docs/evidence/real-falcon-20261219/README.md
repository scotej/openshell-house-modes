# Real Falcon, end to end, 19 Dec 2026

The whole loop on the real Falcon path (`FALCON_MOCK=0`, `DIRECT_LOCKDOWN=0`): the trap's
attachment went to the real Falcon Sandbox, a Next-Gen SIEM detection and a Fusion workflow called
`/lockdown`, and the immune system loaded a vaccine and ran the trial.

- `captures/01-timeline.txt`: the timeline, in Melbourne time.
  [Screenshot](../../img/11-real-falcon-end-to-end.png).
- `trial/`: the evidence folder `trial.py` wrote, copied unchanged from
  `/var/lib/house/trials/20261219-200221-mxu6v3zp/`. The folder name is Melbourne time (the house
  services set `TZ`). The `CREATED` column in `sandboxes.txt` and `sandboxes-after.txt` is UTC,
  and `t` in `stand-in-received.jsonl` is Unix time. The files are the same kinds as in
  [../vaccine-trial-20261219/](../vaccine-trial-20261219/README.md).
  [Screenshot of the table](../../img/12-real-falcon-trial.png).

The "NOT deleted: trial-b-mxu6v3zp" line in `trial/summary.txt` and the screenshot was a false
alarm: OpenShell still listed the sandbox in its Deleting phase (`sandboxes-after.txt`), and
`trial.py` now waits that phase out.

This run predates the battery API change: the attack's battery values were in the request body
(`trial/requests.json`), so the vaccine denied `POST /battery/charge-window` and
`POST /battery/min-soc` as whole endpoints.
