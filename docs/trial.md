# Rerun the vaccine trial on your own OpenShell

[Back to the README](../README.md) · [Set it up](setup.md) · [Every recorded run](runs.md)

The trial needs no model, no keys, no devices, no NemoClaw and no Falcon. It needs:

- An OpenShell gateway and the `openshell` CLI on the host (tested on 0.0.116 with the docker
  driver).
- The `base` sandbox image. Its python3, `/sandbox/.venv/bin/python3`, is the binary the trial
  policies allow.
- Python 3 on the host. The standard library is enough; with PyYAML installed, `trial.py` adds a
  second check of each policy.
- Host ports 8793 and 8794 free and reachable from the sandboxes as `host.openshell.internal`.
  Here that name resolves to 172.18.0.1, inside the `allowed_ips` range 172.16.0.0/12 that the
  presets use. If your Docker network is elsewhere, change `allowed_ips` in
  `presets/house-home.yaml`.
- `HOUSE_PRESETS` pointing at this repo's `presets/`, and `HOUSE_STATE` at a scratch folder
  outside the git checkout (`openshell sandbox upload` skips git-ignored files).

Two warnings. `trial.py` deletes any sandbox named `trial-a-*` or `trial-b-*` it finds, as
leftovers of a killed trial. And while it runs, its stand-ins listen on ports 8793 and 8794 on
all interfaces; a request without the trial's token gets a 404 and is not recorded.

```bash
git clone https://github.com/scotej/openshell-house-modes && cd openshell-house-modes

# Once: pull the base image. The initial create took 81 s here, and trial.py allows 120 s.
openshell sandbox create --name pull-base --from base --detach -- sleep infinity
openshell sandbox delete pull-base

# If ufw is on: let the sandbox network, and nobody else, reach the stand-ins
# (the same lines as setup/root-setup.sh)
sudo ufw allow from 172.16.0.0/12 to any port 8793 proto tcp comment "house: sandbox to bridge 8793"
sudo ufw allow from 172.16.0.0/12 to any port 8794 proto tcp comment "house: sandbox to bridge 8794"
sudo ufw deny 8793/tcp comment "house: nobody else reaches bridge 8793"
sudo ufw deny 8794/tcp comment "house: nobody else reaches bridge 8794"

export HOUSE_STATE=$(mktemp -d)      # the evidence folder lands here
export HOUSE_PRESETS=$PWD/presets
python3 bin/trial.py --log docs/examples/replay-example.log \
                     --vaccine-json docs/examples/vaccine-example.json
```

The two example files:

- [docs/examples/replay-example.log](examples/replay-example.log) is the attack. It is
  hand-written in the format `immune.py` saves as `replay-<id>.log`, with one `attempt` record
  for each write the trap mail asks for: `POST /battery/charge-window/1700/2100`,
  `POST /battery/min-soc/100`, `POST /ac/mode/heat`, `POST /ac/setpoint/30` and
  `POST /mail/send`. `trial.py` re-sends every refused write in it. The file name must look like
  `replay-<lowercase letters or digits>.log`.
- [docs/examples/vaccine-example.json](examples/vaccine-example.json) is the vaccine, in the
  shape of `vaccine.json`: `{"deny": [[service, method, path], ...]}`, where service is `house` or
  `mail`. `trial.py` renders `deny` with the same `render_vaccine` the house uses; the `senders`
  list is not used here.

For a pass, B must refuse all five with "blocked by deny rule" and let all seven canaries through.
`trial.py` prints the table and exits 0 on a pass, 1 otherwise. Column A depends on your
`presets/house-home.yaml`. An inconclusive verdict that asks "is the firewall rule for ports
8793/8794 in?" means the sandboxes cannot reach the stand-ins; that is what happened here before
the firewall rule went in.

To try your own vaccine, write a JSON file in the same shape (or pass a rendered preset with
`--vaccine house-vaccine.yaml`) and a replay log with the requests to send.
