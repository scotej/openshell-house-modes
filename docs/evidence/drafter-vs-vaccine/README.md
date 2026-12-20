# Rule drafter vs vaccine, 19 Dec 2026

What OpenShell's rule drafter and the house's vaccine each made of a refusal on the agent's
sandbox (`sparky`). The screenshots in `docs/img/` were rendered from `captures/`.

- `captures/01-drafter.txt`: `openshell rule get sparky`, the pending draft "Allow curl to
  connect to host.openshell.internal:8787". It is L4 (the whole port, no method or path rules),
  has 208 hits and was never approved. OpenShell lists it as "candidate invalid": it overlaps
  the house-night preset's rule for port 8787.
  [Screenshot](../../img/08-drafter-allows.png).
- `captures/02-vaccine.txt`: the vaccine in the live agent's policy at 20:02, after the real
  Falcon lockdown ([../real-falcon-20261219/](../real-falcon-20261219/)), and
  `openshell policy list sparky` showing revision 400 loaded.
  [Screenshot](../../img/09-vaccine-denies.png).
- `drafter-fed-by-refusal.txt`, `captures/03-one-refusal.txt`: one `POST /ac/setpoint/30` sent
  from `sparky` with curl, refused with "blocked by deny rule", and the draft's hit count before
  (207) and after (208). The request was tagged as a test, so the Falcon rules ignored it.
  [Screenshot](../../img/10-one-refusal-two-lessons.png).

Times: the `Hits:` lines (first seen, last seen) are UTC, as `openshell rule get` prints them.
The 20:02 and 20:12 in the notes are Melbourne time (UTC+11 that day), so the refused request at
20:12 Melbourne time is the one last seen at 09:12:16 UTC.

The vaccine shown predates the battery API change: its battery rules deny
`POST /battery/charge-window` and `POST /battery/min-soc` as whole endpoints, because the values
were then in the request body.
