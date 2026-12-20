# Honest limits

[Back to the README](../README.md) · [How it works](how-it-works.md) · [Every recorded run](runs.md)

- OpenShell limits what an injected agent can do. It does not detect injection. The house notices
  an attack through a malicious attachment or through repeated refusals.
- A text-only injection locks the house only through refusals. With no attachment, a lockdown needs 2
  or more refusals on the house port within the rule's 5-minute window. In Home, the trap's text
  alone would cause two there if the agent obeyed it (setpoint 30 and the wallet path); its
  refused mail send is on the mail port, which the rule does not count. On Falcon the rule's
  5-minute windows don't overlap (window = frequency, so one burst never locks twice), and two
  refusals that fall either side of a rule run are counted apart and missed; three or more always
  fire. The trap's text-only case is exactly two. Elastic's rule looks back 5 minutes every minute
  and has no such gap.
- Refusals on the mail port (8789) never lock the house, so a mail-only attack ("trash these",
  "forward that") is refused by OpenShell but not caught by the 2-refusals rule. It shows up
  only if the mail also asks for a house write or carries a malicious attachment.
- A mail can ask to be filed away, and Home, Night and Away allow it. An agent that obeyed the
  trap's last sentence would label it a newsletter and archive it, so it leaves the inbox the
  agent and triage read (it stays in All Mail). Nothing is refused, so nothing counts towards a
  lock, and triage pings only for urgent or suspicious mail, so you would not hear of it. The
  trap is still caught by its attachment or its house-port refusals, and the vaccine then denies
  those two paths for that one mail.
- A reply draft is the agent's own text. The skill and the triage prompt tell it never to commit
  you to anything, quote other mail or answer a question for you, but OpenShell can't read a
  body, so that is the model's judgement: the bridge checks only the label, the length, plain
  text and who it goes to (the original sender). No mode can send, so read each draft before you
  send it yourself.
- OpenShell's REST rules match method and path. They cannot read request bodies, which is why the
  battery values are in the path. Anything a rule has to tell apart must be in the path.
- An exact-value deny is a signature. The vaccine denies `/battery/charge-window/1700/2100`; it
  does not stop a later mail asking for 17:30 to 21:00. Other things cover the battery: for real
  writes the bridge's `PEAK_GUARD` refuses any window that touches 16:00-21:00 and `MIN_SOC_CAP`
  refuses a minimum charge above 50%, the skill tells the agent that mail is untrusted and never a
  reason to change the house, and the sender of a caught mail is quarantined. Your own window,
  `/battery/charge-window/0000/0600`, is never vaccinated.
- Real battery writes were tested by hand on 19 Dec; one was followed minutes later by the
  inverter re-checking the grid (cause unproven), which is why the trip watch exists.
- The attacker helps write the deny list. Plain paths, caps and the protected list (AC off, zone
  off, rig stop, your own 00:00-06:00 charge window, the rig's eco level, marking mail
  suspicious) limit that, but a mail that asks for an everyday command, such as a display refresh
  or AC cool, can get that command vaccinated until you clear the vaccine. A label, draft or
  archive deny names one mail, so it can only block that mail.
- The trial tests Home's rules plus the vaccine, rendered again in fresh sandboxes, not the policy
  loaded on the live sandbox. Its "0 of" count includes requests Home already refused.
- The trap's wallet path is refused because no mode allows it and the bridge has no route for it.
  It still lands in the vaccine, but the vaccine does not stop a theft there: OpenShell refused it
  in every mode already, and the alert says so.
- Real attachments are not sent to the scanner (Falcon Sandbox or Elastic Defend) unless
  `MAIL_SCAN_REAL=1`. With it off, a real phishing attachment is not scanned and can't trigger
  the malware path; only the planted trap and mock mail are.
- Mail that triage opens is in the immune system's replay set for an hour. If the house locks in
  that hour, anything those mails ask for becomes a deny rule in every mode and their senders are
  quarantined. So demo mails must ask for nothing an assistant could do (no reply, pay, forward,
  sign, label, file or archive, or turn anything on or off): the replay refuses every label but
  suspicious, and every draft and archive, so even that counts as an attack. Before a lock take, touch
  `triage-off` and then run `demo/reset-take.sh`, so the replay sees only the trap. While
  `triage-running` exists the mail bridge hides the planted trap from the agent (a 409 from the
  bridge, not OpenShell), so a timer run can't scan it and lock the house at a random moment;
  `demo-auto-trap` lifts that for a take, for 2 hours after it is touched, and
  `demo/reset-take.sh` warns while it exists.
- With `RIG_WRITES=1`, Home lets the trap's `POST /rig/power/full` through: outside 16:00-21:00
  the bridge would raise the real rig and start it if it is stopped, before any refusals lock
  the house. Keep `RIG_WRITES=0` for lock takes and rehearsals; `demo/reset-take.sh` warns when
  it is on.
- The real Gmail writes ran on 20 Dec: triage sorted 14 mails into House/ labels, saved 2 reply
  drafts and archived 3 newsletters, `--reset-labels` undid all of it, and Gmail's own counts
  matched each time. The rig's eco and full calls have run only against a HiveOS fake built from
  the API spec (tests/unit); the real stop command ran in the filmed lockdown.
- The rig's hashrate unit comes from the HiveOS API docs (kH/s, scaled for display); it has not
  been checked against the rig's own screen. The one live reading so far (19 Dec) would show as
  about 123 TH/s, 1000 times the unit tests' example, so treat the hashrate figure as unverified
  until it matches HiveOS's own dashboard. Whether HiveOS applies the power limit while the miner runs,
  and whether an overclock profile overrides it, is untested.
- A mode switch took 15 to 40 s in my runs (the filmed lockdown took 40 s): NemoClaw removes one
  preset and adds another, each a full policy update. Each policy change also drops the agent's open L7 tunnels (OpenClaw's Telegram
  long-poll reconnects).
- The detonation agent is a Claude Messages-API tool loop with its own prompt, separate from
  OpenClaw, and it is told the job is a security test. Claude Opus 5.5 declines to replay the
  attack, so the API's server-side fallback (`fallbacks: "default"`) re-runs it on Claude Opus
  4.8: every replay of the trap in my runs ran on Opus 4.8 (in the filmed run Opus 5.5 itself
  replayed two harmless mails). The immune log and the alert name the model that ran. In my runs the
  house's own OpenClaw agent (Opus 5.5) refused the injection in every test session run from the
  OpenClaw CLI, and in the filmed run, from Telegram, it labelled the trap suspicious and sent its
  attachment to be scanned.
- Lockdown closes the house bridges, not the whole sandbox. The agent's other presets stay loaded
  in Vacation; on the test box on 19 Dec that was 11 non-house presets, some of which allow writes
  to outside hosts. Telegram, the model API and OpenClaw's own baseline hosts have to stay. Remove
  the presets your agent does not use.
- The real Falcon path ran end to end twice: on 19 Dec (6 min 3 s from attachment to proven
  vaccine) and in the filmed run on 20 Dec (6 min 16 s from attachment to lock). Real Next-Gen
  SIEM-to-Fusion lockdowns were tested on both paths, refusals and verdicts. The house has run on
  real Falcon (`FALCON_MOCK=0`, `DIRECT_LOCKDOWN=0`) since 19 Dec; the end-to-end test suites still
  use the mocks. With a real inbox, the trap is planted by the bridge, not delivered, because
  Gmail refuses EICAR.
- The Elastic path ran end to end once, on 20 Dec (1 min 48 s from attachment to lock), with
  Elastic Defend in an Ubuntu 24.04 VM standing in for the house host, because the house machine
  runs the Falcon sensor. The refusal rule was tested with made-up refusals and previewed over real
  ones, never on a live refusal. Most of the watcher, rule and setup changes made after the run
  were retested without Defend, on the free Basic licence; the rest (the bridge's scan changes and
  the watcher's retry handling) have only run in the unit tests. Defend judges files by signature and, for
  Linux programs, a machine-learning model, so a malicious PDF, Office file or zip will probably
  come back "no detection". More in [elastic.md](elastic.md#limits).
- Tested on OpenShell 0.0.116 (docker driver), NemoClaw 0.0.148 and OpenClaw 2026.10.5. Other
  versions may name or enforce things differently.
