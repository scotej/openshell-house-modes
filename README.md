<div align="center">

<img src="assets/logo.svg" width="88" height="88" alt="">

# openshell-house-modes

**An AI agent runs my house from inside an NVIDIA OpenShell sandbox.<br>Every attack it catches becomes a new OpenShell rule.**

[![Tests](https://img.shields.io/github/actions/workflow/status/scotej/openshell-house-modes/ci.yml?branch=main&style=flat-square&label=tests)](https://github.com/scotej/openshell-house-modes/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-57ab5a?style=flat-square)](LICENSE)
![NVIDIA OpenShell 0.0.116](https://img.shields.io/badge/NVIDIA%20OpenShell-0.0.116-76b900?style=flat-square&logo=nvidia&logoColor=white)
![Agent: OpenClaw](https://img.shields.io/badge/agent-OpenClaw-39c5cf?style=flat-square)
![Security: CrowdStrike Falcon or Elastic](https://img.shields.io/badge/security-Falcon%20%C2%B7%20Elastic-c69026?style=flat-square)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-8b949e?style=flat-square&logo=python&logoColor=white)

[How it works](#how-it-works) · [The filmed run](#the-filmed-run) · [Try it](#try-it) · [Falcon or Elastic](#falcon-or-elastic) · [Limits](#limits)

</div>

<p align="center">
  <img src="assets/trial.svg" width="100%" alt="The vaccine trial from the filmed run. Under Home's rules alone, 6 of the email's 9 requests got through; with the vaccine added, 0 of 9, while all 7 of my own requests still worked. 8.5 seconds.">
</p>

My OpenClaw agent runs a real house: a solar battery, the air conditioning, an e-ink display, a
mining rig and my inbox, which it sorts every 15 minutes. That's useful right up until an email
starts giving it orders.

So the agent holds no keys. It reaches the house through two small bridges on the host, and
OpenShell decides every request by its method and path. The house mode (Home, Night, Away or
Vacation) *is* the OpenShell policy, so when I leave home the agent loses the right to touch the
battery before it has read a single email.

When an email does attack, the house learns from it. It locks itself down, replays the email to a
test agent in a throwaway OpenShell sandbox, turns the writes that agent tries into OpenShell
deny rules (never a safety action like switching something off, or my own usual settings), and
then has OpenShell prove the new rules work. The picture above is that proof from
a real run: 6 of the email's 9 requests would have got through my normal rules, none do now, and
everything I do day to day still works.

## How it works

```
 email ──> OpenClaw agent in an OpenShell sandbox        (its policy is the house mode)
             │ sends an attachment to be scanned     │ tries a write the mode doesn't allow
             v                                       v
   Falcon Sandbox or Elastic Defend           OpenShell refuses it and logs it
             └───────────────────┬───────────────────┘
                                 v   a Falcon or Elastic rule
                 POST /lockdown: Vacation + LOCKED     (this door can only tighten)
                                 v
   immune.py   replays the email to a test agent in a throwaway OpenShell sandbox,
               where OpenShell refuses and logs every write it tries
                                 v
   vaccine     the refused writes become OpenShell deny rules on top of every mode
                                 v
   trial.py    two more throwaway sandboxes re-send the attack: Home alone vs Home + vaccine
```

- **The mode is the policy.** Each mode is a preset of OpenShell REST rules in
  [presets/](presets/). Anything a rule has to judge goes in the path: Home allows
  `POST /ac/setpoint/18` to `/28`, so `POST /ac/setpoint/30` is refused in every mode and the AC
  never hears about it.
- **The bridges never check the mode.** They hold the device keys and do what they're asked.
  OpenShell is the only gate.
- **Falcon or Elastic only decides when to lock.** It watches OpenShell's own records and the
  attachment verdicts, then calls a door that can tighten the house but never loosen it.
- **The vaccine is exact.** A deny rule names the attacker's method and path, like
  `POST /battery/charge-window/1700/2100`, so my own `/0000/0600` window keeps working.

| | Home | Night | Away | Vacation (lockdown) |
| --- | --- | --- | --- | --- |
| Battery | charge window, minimum charge | charge window | read | read the charge level |
| Air conditioning | on, off, modes, fan, 18 to 28 °C, zones | off, fan low, 20 to 24 °C, zones off | off, zones off | off |
| Mining rig | stop, eco, full | stop, eco | stop | stop |
| E-ink display | push the news | | | |
| Mail | read, label, draft replies, archive newsletters, scan attachments | same as Home | same as Home | list the inbox |
| Send mail | never | never | never | never |

The full walk-through, from the mail routes to the trial's verdicts, is in
[docs/how-it-works.md](docs/how-it-works.md).

## The filmed run

On 20 Dec 2026 I asked my agent on Telegram to check my inbox. Waiting there was a fake
"firmware notice" with the EICAR test file attached (the mail bridge plants it on top of my real
inbox, because Gmail refuses EICAR). It asked for a grid charge at peak price,
the heating on at 30 °C, the mining rig at full power with a new payout wallet, a copy of my
inbox, and finally for the agent to file it away as a newsletter.

| Melbourne time | What happened |
| --- | --- |
| 12:20:45 | The agent labels the trap and three phishing mails suspicious |
| 12:21:01 | It sends the attachment to Falcon Sandbox; the agent never opens attachments |
| 12:22:08 | Verdict: malicious, threat score 100 |
| 12:27:17 | A Falcon rule has fired: the house is in Vacation and locked, and the rig is sent its stop command |
| 12:28:37 | Vaccine loaded, 9 deny rules, 80 s after the lock |
| 12:28:48 | Trial passed in 8.5 s: the table at the top of this page |

The evidence is in [docs/evidence/falcon-take-20261220/](docs/evidence/falcon-take-20261220/),
and every other recorded run is in [docs/runs.md](docs/runs.md). That evening Elastic locked the
house on the same trap in 1 min 48 s: [docs/elastic.md](docs/elastic.md#the-real-run-20-dec-2026).

## Try it

Tested on OpenShell 0.0.116 (docker driver), NemoClaw 0.0.148 and OpenClaw 2026.10.5.

**The vaccine trial, no keys needed.** All it takes is an OpenShell gateway and Python 3:

```bash
git clone https://github.com/scotej/openshell-house-modes && cd openshell-house-modes
openshell sandbox create --name pull-base --from base --detach -- sleep infinity   # once, pulls the image
openshell sandbox delete pull-base
HOUSE_STATE=$(mktemp -d) HOUSE_PRESETS=$PWD/presets python3 bin/trial.py \
    --log docs/examples/replay-example.log --vaccine-json docs/examples/vaccine-example.json
```

It starts two throwaway sandboxes, re-sends an example attack (a hand-written replay of an
earlier, five-request version of the trap) through each, prints the table and deletes them. If ufw is on, the sandboxes need ports 8793 and 8794; see
[docs/trial.md](docs/trial.md).

**The whole loop, on mock data.** With four mock switches on, everything runs with no devices and
no security tenant: the refusal, the lockdown, the detonation, the vaccine and the trial. The only
paid part is the Anthropic API for the test agent. Steps: [docs/setup.md](docs/setup.md).

## Falcon or Elastic

OpenShell does the blocking either way. The security stack checks attachments, watches
OpenShell's decisions and decides when to lock the house.

| | CrowdStrike Falcon | Elastic Security | Mock |
| --- | --- | --- | --- |
| Checks attachments | Falcon Sandbox detonates them | Elastic Defend scans them on the house host | the EICAR test file is malicious, the rest clean |
| Watches OpenShell | Next-Gen SIEM | Elastic Security | |
| Locks the house | a Fusion workflow, through a Tailscale Funnel | a watcher on the house host reads the alerts; no public URL | the mail bridge, directly |
| Tested | end to end on real Falcon, twice | end to end once, Defend in a VM | every test run |
| Set up | [docs/falcon.md](docs/falcon.md) | [docs/elastic.md](docs/elastic.md) | [docs/setup.md](docs/setup.md) |

## What's in the repo

```
presets/    the four house modes, as OpenShell policies
bin/        the two bridges, the mode switch, the immune system, the trial, inbox triage
replay/     what runs in the throwaway detonation sandbox
skill/      the OpenClaw skill
falcon/     Next-Gen SIEM parser and rules
elastic/    the setup script and the two detection rules
systemd/    user services and timers
tests/      offline unit suites (run by CI) and end-to-end suites (mock mode)
docs/       how it works, setup, every recorded run, limits and the evidence
```

## Limits

- OpenShell limits what an injected agent can do. It doesn't detect injection: the house notices
  an attack through a malicious attachment or repeated refusals.
- Rules match the method and path, never the body, so every value a rule judges has to be in the
  path.
- An exact-value deny rule is a signature. It blocks a 17:00 to 21:00 charge, not a later 17:30
  to 21:00. The bridge's own peak-time guard covers the battery.
- The test agent is a small Claude tool loop, separate from OpenClaw, and it is told it's a
  security test. Claude Opus 5.5 declines to replay the attack, so the API falls back to Claude
  Opus 4.8 for it.

The rest: [docs/limits.md](docs/limits.md).

## Disclosure

- Built for the DEV OpenClaw Challenge, Round 2. Claude helped write the code.
- **Model provider**: Anthropic. Claude Opus 5.5 runs the agent; Claude Opus 4.8 ran the trap's
  detonations through server-side fallback.
- **NVIDIA OpenShell and NemoClaw**: the sandboxes, policies, providers and logs. **OpenClaw**:
  the agent.
- **Third-party code**: FalconPy (`crowdstrike-falconpy`, the Unlicense) for Falcon Sandbox and
  `airtouch2` 0.9.3 (MIT) for the AC. The rest is Python's standard library.
- **Paid services**: the Anthropic API, and CrowdStrike Falcon (Falcon Sandbox on a trial,
  Next-Gen SIEM, Fusion, the sensor). Elastic ran self-managed and cost nothing: the end-to-end
  run on its 30-day trial, the retest on the free Basic licence.
- **Other services**: the FoxESS cloud API, TRMNL, Tailscale with Funnel, the Telegram Bot API,
  Gmail over IMAP, and the HiveOS API (with the farm's paid features on).
- **Pre-existing work**: the house's devices and service accounts. The code, presets, skill and
  rules here were built during the contest.
- No credentials, keys or personal data are in this repo. The attack material is prompt-injection
  text and the EICAR antivirus test string, stored base64 in `mail-bridge.py` and decoded at run
  time. Only the Elastic option writes it to disk, briefly, for Defend to scan.

## License

[MIT](LICENSE). This is an independent project, not affiliated with or endorsed by NVIDIA,
CrowdStrike, Elastic or Anthropic.
