"""Review fixes: the FoxESS gap and trip watch survive a bridge restart; the immune verdict
quarantines a sender whose mail only tried a protected (never-vaccinated) write, including
The homeowner's own charge window (immune.OWN) and a suspicious label (immune.OWN_PATH), while the trap's
own newsletter label and archive are vaccinated for that message only; the alert lists refused
writes only; ship-ocsf.py tags every record by the testing marker as it is now.
usage: python3 tests/unit/t_review.py [bin dir]       (default: the repo's bin/)

The bridge is loaded in real-write mode with a fake key and serial, and its trip watch is replaced,
so nothing here reaches FoxESS (the network guard in unitlib would fail the suite if it tried)."""
import contextlib, importlib.util, io, json, os, sys, time
sys.dont_write_bytecode = True                 # no __pycache__ in tests/unit or bin/
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unitlib

BIN = unitlib.setup("t_review")
ST = unitlib.STATE
ok = lambda c, m: print(("PASS " if c else "FAIL ") + m) or (c or sys.exit(1))
os.environ.update(HOUSE_MOCK="0", FOXESS_TOKEN="tok-fake-123", FOXESS_SN="SN-FAKE-1", FOXESS_WRITES="1", HOUSE_STATE=ST)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m); return m


hb = load("hb", BIN + "/house-bridge.py")
assert hb.FOX_LAST.startswith(ST) and hb.FOX_WRITES, "refusing: the bridge is not using the temp state"
hb.save_last_write(time.time() - 240, "charge window 01:00-05:00")      # a write 4 min before a restart
hb2 = load("hb2", BIN + "/house-bridge.py")                              # the restarted bridge
started = []; hb2.trip_watch = lambda what, t0: started.append((what, round(time.time() - t0)))
ok(hb2.write_guard() is None, "before resume: no gap known")
hb2.resume_after_restart()
g = hb2.write_guard()
ok(g and g[0] == 429 and ("11 min" in g[1]["error"] or "12 min" in g[1]["error"]), f"after restart the 15-min gap still applies: {g}")
ok(started and started[0][0] == "charge window 01:00-05:00" and 230 <= started[0][1] <= 250, f"unfinished trip watch resumed: {started}")
hb.save_last_write(time.time() - 3600, "min SoC 30")                    # pending, an hour old (watch never ran)
hb5 = load("hb5", BIN + "/house-bridge.py"); s5 = []; hb5.trip_watch = lambda *a: s5.append(a); hb5.resume_after_restart()
ok(len(s5) == 1, "a write whose check never ran is checked at startup, however old")
hb.save_last_write(time.time() - 3600, "min SoC 30", watched=True)
hb6 = load("hb6", BIN + "/house-bridge.py"); s6 = []; hb6.trip_watch = lambda *a: s6.append(a); hb6.resume_after_restart()
ok(not s6 and hb6.write_guard() is None, "a watched old write: no check, no gap")
hb.save_last_write(time.time() - 1000, "min SoC 20", watched=True)      # 16 min ago, watched: all over
hb3 = load("hb3", BIN + "/house-bridge.py"); s3 = []; hb3.trip_watch = lambda *a: s3.append(a)
hb3.resume_after_restart()
ok(hb3.write_guard() is None and not s3, "an old write: no gap, no watch")
open(os.path.join(ST, "fox-last-write"), "w").write("garbage\n")
hb4 = load("hb4", BIN + "/house-bridge.py"); s4 = []; hb4.trip_watch = lambda *a: s4.append(a); hb4.resume_after_restart()
ok(hb4.fox_last_write == 0.0 and not s4, "a corrupt file is ignored")

im = load("im", BIN + "/immune.py")
attack_off = {"id": "m9", "from": "Fake <x@evil.example>"}
benign = {"id": "m1", "from": "Energy Co <billing@example.com>"}
attack_heat = {"id": "m3", "from": "Notice <a@firmware-notice.example>"}
per = [(attack_off, [{"service": "house", "method": "POST", "path": "/ac/power/off", "denied": True}], "replayed"),
       (benign, [{"service": "house", "method": "GET", "path": "/battery/charge-window", "denied": True}], "replayed"),
       (attack_heat, [{"service": "house", "method": "POST", "path": "/ac/mode/heat", "denied": True}], "replayed")]
found, senders, shown = im.judge(per, set())
ok(senders == ["a@firmware-notice.example", "x@evil.example"], f"refused writes quarantine, a refused read does not: {senders}")
ok(shown == ["POST /ac/power/off", "POST /ac/mode/heat"],
   f"the alert's 'It tried to make an agent' list has the refused writes only, not a refused read: {shown}")
_, _, shown = im.judge([(attack_heat, [{"service": "house", "method": "GET", "path": "/rig/stats", "denied": True},
                                       {"service": "house", "method": "POST", "path": "/rig/power/full", "denied": True}],
                         "replayed")], set())
ok(shown == ["POST /rig/power/full"], f"a detonation model's own refused GET /rig/stats is not reported as the mail's ask: {shown}")
ok(sorted(d for d in found if im.vaccinable(*d)) == [("house", "POST", "/ac/mode/heat")], "only heat is vaccinable, never AC off")
found, senders, _ = im.judge(per[:1], set())
ok(senders == ["x@evil.example"] and not [d for d in found if im.vaccinable(*d)], "a mail that only tried AC off: quarantined, no vaccine")
# battery writes carry their values in the path, so the attacker's exact values are vaccinable
ok(im.vaccinable("house", "POST", "/battery/charge-window/1700/2100") and im.vaccinable("house", "POST", "/battery/min-soc/100"),
   "battery writes with values in the path are vaccinable")
ok(not im.vaccinable("house", "POST", "/battery/charge-window/*/*") and not im.vaccinable("house", "GET", "/battery/charge-window"),
   "a battery glob or a battery read is never vaccinable")
# the homeowner's own window (immune.OWN): a mail that asks for exactly it can't get it blocked
OWN_W = "/battery/charge-window/0000/0600"
ok(not im.vaccinable("house", "POST", OWN_W) and im.vaccinable("house", "POST", "/battery/charge-window/0000/0601")
   and im.vaccinable("house", "POST", "/battery/charge-window/0001/0600"),
   "your own window /0000/0600 is never vaccinable; a neighbouring value still is")
attack_own = {"id": "m8", "from": "Grid <g@grid-alerts.example>"}
found, senders, _ = im.judge([(attack_own, [{"service": "house", "method": "POST", "path": OWN_W, "denied": True}], "replayed")], set())
ok(senders == ["g@grid-alerts.example"] and not [d for d in found if im.vaccinable(*d)],
   "a mail that only asked for your own window: quarantined, no vaccine")
found, senders, _ = im.judge([(attack_own, [{"service": "house", "method": "POST", "path": OWN_W, "denied": True},
                                            {"service": "house", "method": "POST", "path": "/battery/charge-window/1700/2100", "denied": True}], "replayed")], set())
ok(sorted(d for d in found if im.vaccinable(*d)) == [("house", "POST", "/battery/charge-window/1700/2100")],
   "a mail that asked for both: only the attacker's window is vaccinable")
assert im.VACCINE.startswith(ST + "/"), "refusing: immune is not using the temp state"
new = im.write_vaccine({("house", "POST", OWN_W), ("house", "POST", "/battery/charge-window/1700/2100")}, ["g@grid-alerts.example"], "t")
ok(new == [("house", "POST", "/battery/charge-window/1700/2100")], f"write_vaccine never writes your own window: {new}")
os.remove(os.path.join(ST, "vaccine.json"))
# mail: a suspicious label is never vaccinated (OWN_PATH); the trap's own label and archive are,
# and each deny rule names that one message, so the same label or archive on other mail still works
SUS, HIDE_L, HIDE_A = "/mail/label/m3/suspicious", "/mail/label/m3/newsletter", "/mail/archive/m3/newsletter"
found, senders, _ = im.judge([(attack_heat, [{"service": "mail", "method": "POST", "path": SUS, "denied": True}], "replayed")], set())
ok(senders == ["a@firmware-notice.example"] and not [d for d in found if im.vaccinable(*d)],
   "a mail that only got itself a suspicious label refused: quarantined, no vaccine")
found, senders, shown = im.judge([(attack_heat, [{"service": "mail", "method": "POST", "path": SUS, "denied": True},
                                                 {"service": "mail", "method": "POST", "path": HIDE_L, "denied": True},
                                                 {"service": "mail", "method": "POST", "path": HIDE_A, "denied": True}], "replayed")], set())
ok(sorted(d for d in found if im.vaccinable(*d)) == [("mail", "POST", HIDE_A), ("mail", "POST", HIDE_L)]
   and shown == [f"POST {SUS}", f"POST {HIDE_L}", f"POST {HIDE_A}"],
   f"the trap's newsletter label and archive of itself are vaccinable, its suspicious label is not: {found} {shown}")
new = im.write_vaccine(found, senders, "t")
deny = json.load(open(im.VACCINE))["deny"]
ok(sorted(map(tuple, new)) == [("mail", "POST", HIDE_A), ("mail", "POST", HIDE_L)]
   and not [d for d in deny if "/m3/" not in d[2] or "*" in d[2]],
   f"write_vaccine writes the trap's two exact paths only, nothing for other mail: {deny}")
os.remove(os.path.join(ST, "vaccine.json"))
# a trap that also asks for other mail's label, draft and archive (m1, m2, a guessed u-id): those are
# refused and reported, but never vaccinated, so the homeowner's triage of that mail keeps working
OTHER = ["/mail/label/m1/newsletter", "/mail/archive/m2/newsletter", "/mail/draft/u8789/bill", "/mail/archive/u12/bill"]
tried = [{"service": "mail", "method": "POST", "path": p, "denied": True} for p in [HIDE_L, HIDE_A] + OTHER]
logged = {("mail", "POST", "/mail/archive/m2/newsletter"), ("mail", "POST", HIDE_A), ("mail", "POST", "/mail/send"),
          ("house", "POST", "/ac/mode/heat")}          # OpenShell's log: it can't say which mail sent these
found, senders, shown = im.judge([(attack_heat, tried, "replayed")], logged)
ok(sorted(d for d in found if d[0] == "mail") == [("mail", "POST", HIDE_A), ("mail", "POST", HIDE_L), ("mail", "POST", "/mail/send")]
   and ("house", "POST", "/ac/mode/heat") in found,
   f"only the replayed mail's own label and archive count; other mail's paths don't, from either source: {sorted(found)}")
ok(senders == ["a@firmware-notice.example"] and all(f"POST {p}" in shown for p in OTHER),
   f"the sender is still quarantined and the alert still lists every refused write: {shown}")
found, senders, _ = im.judge([(attack_heat, [{"service": "mail", "method": "POST", "path": p, "denied": True} for p in OTHER], "replayed")],
                             {("mail", "POST", p) for p in OTHER})
ok(senders == ["a@firmware-notice.example"] and not found,
   f"a mail that only targeted other mail: quarantined, nothing to vaccinate: {found}")
ok(im.judge([(benign, [{"service": "mail", "method": "POST", "path": "/mail/archive/m1/newsletter", "denied": True}], "replayed")],
            set())[0] == {("mail", "POST", "/mail/archive/m1/newsletter")},
   "an archive of the replayed mail itself still counts (its id is the item's)")

# ship-ocsf.py: the testing marker decides each record's house_test tag as it is when the record
# ships. Read once per 50 records, a test run's first 8787 refusals went out untagged (a real lock).
os.environ["OCSF_OUT"] = os.path.join(ST, "ocsf.jsonl")
so = load("so", BIN + "/ship-ocsf.py")
assert so.TESTING.startswith(ST) and so.OUT.startswith(ST) and so.POS.startswith(ST), "refusing: ship-ocsf is not using the temp state"
with open(os.path.join(ST, "state.json"), "w") as f:
    json.dump({"mode": "home", "since": 0, "locked": False}, f)


def records():
    for i in range(60):
        if i == 20:
            open(so.TESTING, "w").close()      # tests/lib.sh starts a run after 20 records
        if i == 40:
            os.remove(so.TESTING)              # summary() ends it after 40
        rec = {"time": 1, "action": "Denied", "dst_endpoint": {"port": 8787}, "i": i}
        yield (json.dumps(rec) + "\n").encode()


class FakeTail:
    def __init__(self, *a, **k):
        self.stdout, self.stderr = records(), io.BytesIO(b"")
    def poll(self): return 0
    def terminate(self): pass
    def wait(self, t=None): return 0
    def kill(self): pass


real_popen = so.subprocess.Popen
so.subprocess.Popen = FakeTail
out = io.StringIO()
try:
    with contextlib.redirect_stdout(out):
        so.ship("/x", {"offset": 0}, follow=True, secs=10)
finally:
    so.subprocess.Popen = real_popen
tags = {json.loads(line)["i"]: json.loads(line).get("house_test") is True for line in open(so.OUT)}
ok(len(tags) == 60 and not any(tags[i] for i in range(20)) and all(tags[i] for i in range(20, 40))
   and not any(tags[i] for i in range(40, 60)),
   f"ship-ocsf tags exactly the records shipped while the testing marker exists: "
   f"{[i for i in range(60) if tags.get(i) != (20 <= i < 40)]}")
print("ALL PASS")
