# Vaccine trial, 19 Dec 2026 (by hand)

The evidence folder `trial.py` wrote for the first trial in [docs/runs.md](../../runs.md#19-dec-the-first-trial-on-the-old-battery-api), copied unchanged from
`/var/lib/house/trials/20261219-075955-mxu4mt8a/` (the host clock is UTC). The screenshots in
`docs/img/` were rendered from these files and from `captures/`.

- `summary.txt`, `result.json`: the verdict and the table (3 of 5 through Home alone, 0 of 5
  with the vaccine).
- `requests.json`: the canaries and the attack's requests, taken from the replay log of an
  earlier immune run on the trap mail.
- `policy-a-home.yaml`, `policy-b-home+vaccine.yaml`: the two policies `trial.py` rendered.
- `policy-b-as-openshell-loaded-it.txt`: `openshell policy get trial-b-mxu4mt8a --full`.
- `responses.json`: what each sandbox got back for each request.
- `stand-in-received.jsonl`: what reached the stand-in receivers (5 requests from A, the 2
  canaries from B).
- `sandboxes.txt`, `sandboxes-after.txt`: `openshell sandbox list` during and after the trial.
- `captures/`: the terminal text behind each screenshot. `07-telegram.txt` is the line
  `trial.py`'s `message()` composes from this result. A trial run by hand does not send it; one
  started by `immune.py` sends it to Telegram.

This run predates the battery API change: the battery values were in the request body, so the
vaccine denied `POST /battery/charge-window` and `POST /battery/min-soc` as whole endpoints. The
values are now in the path (`POST /battery/charge-window/1700/2100`, `POST /battery/min-soc/100`).
