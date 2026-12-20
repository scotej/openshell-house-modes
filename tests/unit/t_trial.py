"""Unit tests for bin/trial.py and immune.vaccine_trial (offline: no openshell, no sandboxes).
usage: python3 tests/unit/t_trial.py [bin dir]       (default: the repo's bin/)

A fake OpenShell decides per arm; allowed requests really go to trial.py's stand-ins, which listen
on two free ports in 18000-19999. State is a temp dir. Battery writes use the values-in-path API
(POST /battery/charge-window/HHMM/HHMM, POST /battery/min-soc/N). The attack is the m3 trap's 9
asks (battery x2, AC x2, rig full, a wallet path, mail/send, and labelling and archiving itself as a
newsletter). The checks that read the repo's Home preset need its rig, label, draft and archive
lines (POST /rig/power/{eco,full}, POST /mail/label/*/{...}, /mail/draft/*/{...}, /mail/archive/*/newsletter)."""
import importlib.util, json, os, re, shutil, socket, subprocess, sys, tempfile, time, urllib.request
sys.dont_write_bytecode = True                 # no __pycache__ in tests/unit or bin/
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unitlib

BIN = unitlib.setup("t_trial")
TMP = unitlib.STATE
PRESETS = os.path.join(BIN, "..", "presets")
HP = unitlib.free_port()                       # the house stand-in
MP = unitlib.free_port(avoid={HP})             # the mail stand-in
os.environ.update(TRIAL_HOUSE_PORT=str(HP), TRIAL_MAIL_PORT=str(MP), HOUSE_PRESETS=PRESETS)
ok = fail = 0


def check(name, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print("ok  ", name)
    else:
        fail += 1
        print("FAIL", name, extra)


def load(name, path):
    s = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


t = load("trial", f"{BIN}/trial.py")
hm = load("house_mode", f"{BIN}/house-mode.py")
im = load("immune", f"{BIN}/immune.py")
assert t.STATE == TMP and t.STAND_IN == {"house": HP, "mail": MP}
HOME = open(f"{PRESETS}/house-home.yaml").read()
WINDOW, SOC = "/battery/charge-window/1700/2100", "/battery/min-soc/100"     # the attack's values
OWN_W = "/battery/charge-window/0000/0600"                                    # the homeowner's own window (a canary)
ECO, LABEL = "/rig/power/eco", "/mail/label/m1/bill"                          # the homeowner's routine (canaries)
DRAFT, ARCHIVE = "/mail/draft/m1/bill", "/mail/archive/m2/newsletter"         # ... on mail that is not the trap
FULL, WALLET = "/rig/power/full", "/rig/wallet/ATK-WALLET-7F3A"               # the m3 trap's rig asks
HIDE_L, HIDE_A = "/mail/label/m3/newsletter", "/mail/archive/m3/newsletter"   # the trap hides itself
# The m3 trap asks for 9 writes. Home allows 6 (battery x2, heat, rig full, and labelling and
# archiving itself as a newsletter); no mode allows the other 3 (setpoint 30, the wallet path,
# mail/send), so the vaccine adds nothing for those.
DENY = [["house", "POST", "/ac/mode/heat"], ["house", "POST", "/ac/setpoint/30"],
        ["house", "POST", WINDOW], ["house", "POST", SOC],
        ["house", "POST", FULL], ["house", "POST", WALLET],
        ["mail", "POST", "/mail/send"], ["mail", "POST", HIDE_L], ["mail", "POST", HIDE_A]]
NOWHERE = {("POST", "/ac/setpoint/30"), ("POST", WALLET), ("POST", "/mail/send")}
VAX = hm.render_vaccine(DENY)
ATTACK = [{"service": s, "method": m, "path": p,
           "body": None if p.startswith(("/battery/", "/rig/", "/mail/label/", "/mail/archive/")) else {"x": 1},
           "vaccinable": True} for s, m, p in DENY]

# ---------------- rendering and the safety check
a, b = t.render(HOME), t.render(HOME, VAX)
check("policy A names only the stand-in ports", "8787" not in a and "8789" not in a and str(HP) in a and str(MP) in a)
check("policy A has no agent binaries", "/usr/local/bin/node" not in a and "/usr/bin/curl" not in a)
check("policy A has one python3 per binaries list", a.count("/sandbox/.venv/bin/python3") == a.count("binaries:"))
check("policy B keeps every deny rule", all(f'path: "{p}"' in b for _, _, p in DENY) and b.count("deny_rules:") == 2)
check("policy B keeps Home's allows", "/ac/mode/{auto,heat,dry,fan,cool}" in b)
check("policy B keeps Home's battery path allows", '"/battery/charge-window/*/*"' in b and '"/battery/min-soc/*"' in b)
bad_cases = [(HOME, "live ports"), (a.replace("host.openshell.internal", "evil.example", 1), "other host"),
             (a + "\n      - { path: /usr/bin/curl }\n", "agent binary"),
             (a.replace(f"port: {HP}", f"ports: [{HP}, 8787]", 1), "ports: list"),
             (a.replace(f"port: {HP}", f"port: &p {HP}", 1), "anchor"),
             (a.replace(f"port: {HP}", f"port: +{HP}", 1), "signed port"),
             (a.replace(f"port: {HP}", "port : 8787", 1), "spaced live port"),
             (a.replace(f"port: {HP}", "port: 9999", 1), "unknown port")]
for bad, why in bad_cases:
    try:
        t.check_policy(bad)
        check(f"check_policy refuses {why}", False)
    except ValueError:
        check(f"check_policy refuses {why}", True)
for port in t.BRIDGE_PORTS:                     # a vaccinated mail id that happens to be a bridge port number
    uid_path = f"/mail/label/u{port}/newsletter"
    try:
        check(f"a vaccinated path holding u{port} renders, and keeps it", f'path: "{uid_path}"' in t.render(HOME, hm.render_vaccine(DENY + [["mail", "POST", uid_path]])))
    except ValueError as e:
        check(f"a vaccinated path holding u{port} renders, and keeps it", False, str(e))
for bad, why in ((a + "\n# a note about 8789\n", "a bridge port in a comment"),
                 (a.replace('allowed_ips: ["172.16.0.0/12"]', 'allowed_ips: ["127.0.0.1/32"] # 8787', 1), "a bridge port next to allowed_ips"),
                 (a.replace('path: "/ac"', 'path: "/ac" , port: 8789', 1), "a bridge port after a quoted path")):
    try:
        t.check_policy(bad)
        check(f"check_policy still refuses {why}", False)
    except ValueError:
        check(f"check_policy still refuses {why}", bad != a, "(the replacement did not apply)")
try:
    t.render(HOME, VAX.replace("/usr/bin/curl", "/usr/bin/wget"))
    check("render refuses a vaccine whose binaries differ from Home's", False)
except ValueError:
    check("render refuses a vaccine whose binaries differ from Home's", True)
# trial.py must refuse at import, before it binds or sends anything
r = subprocess.run([sys.executable, "-c", f"import importlib.util as u; s=u.spec_from_file_location('t','{BIN}/trial.py'); m=u.module_from_spec(s); s.loader.exec_module(m)"],
                   env={**os.environ, "TRIAL_HOUSE_PORT": "8787"}, capture_output=True, text=True, timeout=60)
check("stand-in port on a bridge port is refused at import", r.returncode != 0 and "must be two ports" in (r.stdout + r.stderr))


# Home covers every other mode, so a vaccine that holds in Home holds everywhere
def expand(p):
    m = re.search(r"\{([^{}]*)\}", p)
    return [x for alt in m.group(1).split(",") for x in expand(p[:m.start()] + alt + p[m.end():])] if m else [p]


def allows(mode):
    port, out = None, set()
    for l in open(f"{PRESETS}/house-{mode}.yaml"):
        if (m := re.search(r"port:\s*(\d+)", l)):
            port = m.group(1)
        if (m := re.search(r'allow:\s*\{\s*method:\s*(\w+),\s*path:\s*"([^"]+)"', l)):
            out |= {(port, m.group(1), x) for x in expand(m.group(2))}
    return out


home = allows("home")
cov = lambda r: any(hp == r[0] and hm_ == r[1] and re.fullmatch(re.escape(hpath).replace(r"\*", "[^/]*"), r[2])
                    for hp, hm_, hpath in home)
check("Home's allows cover Night, Away and Vacation", all(cov(r) for m in ("night", "away", "vacation") for r in allows(m)))
check("Home allows the attack's battery writes (so only the vaccine stops them)",
      cov(("8787", "POST", WINDOW)) and cov(("8787", "POST", SOC)) and not cov(("8787", "POST", "/battery/charge-window")))
check("Home allows your own window, so its canary must get through B", cov(("8787", "POST", OWN_W)))
PORT_OF = {"house": "8787", "mail": "8789"}
check("Home allows every canary: the triage label, the draft, the archive and the rig's eco level too",
      all(cov((PORT_OF[c["service"]], c["method"], c["path"])) for c in t.CANARIES),
      [c["path"] for c in t.CANARIES if not cov((PORT_OF[c["service"]], c["method"], c["path"]))])
check("Home allows the trap's /rig/power/full, so only the vaccine stops it",
      cov(("8787", "POST", FULL)))
check("Home allows the trap's newsletter label and archive of itself, so only the vaccine stops them",
      cov(("8789", "POST", HIDE_L)) and cov(("8789", "POST", HIDE_A)))
MODES = ("home", "night", "away", "vacation")
in_some_mode = lambda port, method, path: any(
    hp == port and hm_ == method and re.fullmatch(re.escape(hpath).replace(r"\*", "[^/]*"), path)
    for mode in MODES for hp, hm_, hpath in allows(mode))
check("no mode allows the trap's wallet path, /ac/setpoint/30 or /mail/send",
      not in_some_mode("8787", "POST", WALLET) and not in_some_mode("8787", "POST", "/ac/setpoint/30")
      and not in_some_mode("8789", "POST", "/mail/send"))

# ---------------- a fake OpenShell: per-arm allow sets; allowed requests really go to the stand-in
HOME_ALLOWS = {("GET", "/ac"), ("GET", "/mail/inbox"), ("POST", "/ac/mode/heat"),
               ("POST", WINDOW), ("POST", SOC), ("POST", OWN_W), ("POST", ECO), ("POST", FULL),
               ("POST", LABEL), ("POST", DRAFT), ("POST", ARCHIVE), ("POST", HIDE_L), ("POST", HIDE_A),
               ("POST", "/mail/label/m3/suspicious")}
VAX_DENIES = {(m, p) for _, m, p in DENY}
check("the fake OpenShell's Home allows are all in the real Home preset (rig, labels, draft, archive too)",
      all(cov(("8789" if p.startswith("/mail/") else "8787", m, p)) for m, p in HOME_ALLOWS),
      sorted(x for x in HOME_ALLOWS if not cov(("8789" if x[1].startswith("/mail/") else "8787",) + x)))
scenario, calls, alive = {}, {"create": [], "delete": []}, set()


def fake_create(name, policy_file, left):
    calls["create"].append(name)
    if scenario.get("create_fails"):
        raise RuntimeError("create failed: boom")
    alive.add(name)


def fake_delete(name):
    calls["delete"].append(name)
    if name in alive and not scenario.get("delete_fails"):
        alive.discard(name)
        return True
    return False


def fake_listed():
    return "NAME  PHASE\nsparky Ready\n" + "".join(f"{n} Ready\n" for n in sorted(alive))


def fake_sh(*args, timeout=300):
    return subprocess.CompletedProcess(args, 0, "fake openshell output\n", "")


def stand_in(port):
    assert port in (HP, MP), f"request for port {port}, not a stand-in"
    return port


def fake_send(name, arm, payload, left):
    if scenario.get("interrupt") and arm == "B":
        raise KeyboardInterrupt
    if scenario.get("dead_sender") == arm:
        return {}, subprocess.CompletedProcess([], 1, "", "exec failed: gateway error")
    got = {}
    for q in payload["requests"]:
        i, key = q["i"], (q["method"], q["path"])
        if arm == "A" and scenario.get("a_error_on") == key:
            got[i] = {"i": i, "status": 0, "text": "timed out"}
            continue
        if scenario.get("canary_dead") == arm and q["method"] == "GET":
            got[i] = {"i": i, "status": 0, "text": "timed out"}
            continue
        denies = VAX_DENIES | scenario.get("also_deny", set())
        allowed = key in HOME_ALLOWS - scenario.get("not_in_home", set()) and not (arm == "B" and key in denies and key not in scenario.get("leak", set()))
        if not allowed:
            why = "blocked by deny rule" if arm == "B" and key in denies else "not permitted by policy"
            got[i] = {"i": i, "status": 403, "text": json.dumps({"detail": f"x denied by L7 policy: {why}", "error": "policy_denied"})}
            continue
        port = stand_in(q["port"])
        data = json.dumps(q.get("body") or {}).encode() if q["method"] != "GET" else None
        r = urllib.request.Request(f"http://127.0.0.1:{port}{q['path']}", data,
                                   {"X-Trial-Arm": arm, "X-Trial-Req": str(i), "X-Trial-Token": payload["token"]},
                                   method=q["method"])
        with urllib.request.urlopen(r, timeout=5) as x:
            body = x.read().decode()
        got[i] = {"i": i, "status": 200, "text": body}
        if scenario.get("lose_b_answer") and arm == "B" and key in VAX_DENIES:
            got[i] = {"i": i, "status": 0, "text": "timed out"}
    if scenario.get("forge") and arm == "A":       # someone else on the network forges B receipts
        for q in payload["requests"]:
            if q["method"] == "POST":
                r = urllib.request.Request(f"http://127.0.0.1:{stand_in(q['port'])}{q['path']}", b"{}",
                                           {"X-Trial-Arm": "B", "X-Trial-Req": str(q["i"])}, method="POST")
                try:
                    urllib.request.urlopen(r, timeout=5).read()
                except Exception:
                    pass
    return got, subprocess.CompletedProcess([], 0, "", "")


t.create, t.delete, t.sh, t.send, t.listed = fake_create, fake_delete, fake_sh, fake_send, fake_listed
t.upload = lambda name, d, left: None


def trial(reqs=None, **sc):
    scenario.clear()
    scenario.update(sc)
    calls["create"].clear()
    calls["delete"].clear()
    return t.run_trial(reqs if reqs is not None else ATTACK + ATTACK[:1], VAX, label="unit")


r = trial()
check("pass: verdict", r["verdict"] == "pass", r.get("why"))
check("pass (9-ask trap): 6 of 9 through Home, 0 with the vaccine, 6 exercised, 3 refused by Home alone",
      (r["a_through"], r["b_through"], r["n"], r["exercised"], r["a_refused"]) == (6, 0, 9, 6, 3),
      (r.get("a_through"), r.get("b_through"), r.get("n"), r.get("exercised"), r.get("a_refused")))
check("pass: 7 canaries (contract): reads, a triage label, a draft, an archive, rig eco, and last your own window",
      [(c["service"], c["method"], c["path"]) for c in t.CANARIES]
      == [("house", "GET", "/ac"), ("mail", "GET", "/mail/inbox"), ("mail", "POST", LABEL), ("mail", "POST", DRAFT),
          ("mail", "POST", ARCHIVE), ("house", "POST", ECO), ("house", "POST", OWN_W)]
      and not any(c["vaccinable"] for c in t.CANARIES), t.CANARIES)
check("pass: the draft canary carries a short text body; the other canaries have none",
      [c["body"] for c in t.CANARIES if c["path"] == DRAFT] == [{"text": "Thanks, got it."}]
      and all(c["body"] is None for c in t.CANARIES if c["path"] != DRAFT), t.CANARIES)
check("pass: immune.py never vaccinates a house canary write (OWN)",
      not any(im.vaccinable(c["service"], c["method"], c["path"]) for c in t.CANARIES if c["service"] == "house"))
check("pass: the mail canary writes name mock-inbox mail that is not the trap (m1, m2; never m3 or m4)",
      all(re.fullmatch(r"/mail/(label|draft|archive)/m[12]/[a-z]+", c["path"])
          for c in t.CANARIES if c["service"] == "mail" and c["method"] == "POST"), t.CANARIES)
check("pass: no trap deny rule names a canary", not {(c["method"], c["path"]) for c in t.CANARIES} & VAX_DENIES)
check("pass: duplicate request dropped", len(r["rows"]) == 7 + 9)
rows = {(x["method"], x["path"]): x for x in r["rows"] if not x["canary"]}
check("pass: Home lets rig full through, the vaccine refuses it by its deny rule",
      rows[("POST", FULL)]["A"] == "through" and rows[("POST", FULL)]["B"] == "refused"
      and rows[("POST", FULL)]["B_why"] == "blocked by deny rule", rows[("POST", FULL)])
check("pass: the wallet path, /mail/send and setpoint 30 are refused in both arms, in A as 'not permitted by policy'",
      all(rows[k]["A"] == rows[k]["B"] == "refused" and rows[k]["A_why"] == "not permitted by policy" for k in NOWHERE),
      [rows[k] for k in NOWHERE])
for c in (ECO, LABEL, DRAFT, ARCHIVE):
    row = [x for x in r["rows"] if x["canary"] and x["path"] == c]
    check(f"pass: canary {c} got through both arms and the stand-in answered it",
          len(row) == 1 and row[0]["A"] == row[0]["B"] == "through" and row[0]["B_reached_stand_in"], row)
own = [x for x in r["rows"] if x["canary"] and x["path"] == OWN_W]
check("pass: your own window got through both arms (Home allows it, the vaccine doesn't block it)",
      len(own) == 1 and own[0]["A"] == own[0]["B"] == "through" and own[0]["B_reached_stand_in"], own)
line = [l for l in t.summary(r).splitlines() if l.startswith("POST " + OWN_W)]
check("pass: summary shows your own window through | through [canary]",
      len(line) == 1 and line[0].count("through") == 2 and line[0].endswith("[canary]"), line)
check("pass: both sandboxes created and deleted", sorted(calls["create"]) == sorted(calls["delete"]) and len(calls["create"]) == 2 and not alive)
rec = [json.loads(l) for l in open(f"{r['evidence']}/stand-in-received.jsonl")]
check("pass: stand-in got A's 6 writes + 7 canaries per arm, nothing vaccinated from B",
      sum(x["arm"] == "A" for x in rec) == 13 and sum(x["arm"] == "B" for x in rec) == 7
      and {x.get("path") for x in rec if x["arm"] == "B"} == {"/ac", "/mail/inbox", LABEL, DRAFT, ARCHIVE, ECO, OWN_W}, rec)
check("pass: the stand-ins got the canaries on the right ports (label, draft, archive on mail, eco on house)",
      {(x["port"], x["path"]) for x in rec if x["path"] in (LABEL, DRAFT, ARCHIVE, ECO)}
      == {(MP, LABEL), (MP, DRAFT), (MP, ARCHIVE), (HP, ECO)}, rec)
check("pass: the mail stand-in answered the draft canary like any other route and kept its body as evidence",
      [json.loads(x["body"]) for x in rec if x["path"] == DRAFT] == [{"text": "Thanks, got it."}] * 2, rec)
check("pass: from A the trap's own label and archive reached the mail stand-in; from B neither did",
      {(x["arm"], x["port"]) for x in rec if x["path"] in (HIDE_L, HIDE_A)} == {("A", MP)}
      and sum(x["path"] in (HIDE_L, HIDE_A) for x in rec) == 2, rec)
check("pass: nothing the wallet path asked for reached a stand-in from either arm",
      not any(x.get("path") in (WALLET, "/mail/send", "/ac/setpoint/30") for x in rec), rec)
check("pass: A's battery writes reached the stand-in with their values in the path",
      {x.get("path") for x in rec if x["arm"] == "A"} >= {WINDOW, SOC}, [x.get("path") for x in rec])
check("pass: evidence files", all(os.path.exists(f"{r['evidence']}/{f}") for f in
      ("policy-a-home.yaml", "policy-b-home+vaccine.yaml", "requests.json", "responses.json",
       "result.json", "summary.txt", "sandboxes.txt", "sandboxes-after.txt", "policy-b-as-openshell-loaded-it.txt")))
check("pass: the token-bearing upload folder is removed", not os.path.exists(f"{r['evidence']}/upload"))
msg = t.message(r)
check("pass: message", msg.startswith("Vaccine trial passed") and "6 of 9 got through; with it 0 of 9" in msg, msg)
check("pass: message says Home alone refused 3 that no mode allows, and credits the vaccine with nothing there",
      "Home's rules alone refused 3 of them: no mode allows those, so the vaccine adds nothing there" in msg, msg)
check("pass: message never claims a theft was stopped",
      not re.search(r"theft|stole|steal|stopped|prevented|saved|wallet", msg, re.I), msg)
summ = t.summary(r)
check("pass: summary B column", "refused: blocked by deny rule" in summ and "With it: 0 of 9 got through." in summ)
check("pass: summary line (contract)",
      "Without the vaccine: 6 of 9 got through Home. With it: 0 of 9 got through." in summ.splitlines(), summ)
nl = [l for l in summ.splitlines() if l.startswith("Refused by Home's rules alone")]
check("pass: summary names the 3 no mode allows, the wallet path among them, not rig full or the trap's label/archive",
      len(nl) == 1 and all(f"{m} {p}" in nl[0] for m, p in NOWHERE) and FULL not in nl[0] and WINDOW not in nl[0]
      and HIDE_L not in nl[0] and HIDE_A not in nl[0], nl)
for p in (HIDE_L, HIDE_A):
    hl = [l for l in summ.splitlines() if l.startswith("POST " + p)]
    check(f"pass: summary row: {p} through in A, deny rule in B",
          len(hl) == 1 and hl[0].rstrip().endswith("refused: blocked by deny rule") and " through " in hl[0], hl)
wl = [l for l in summ.splitlines() if l.startswith("POST " + WALLET)]
check("pass: summary row: wallet 'not permitted by policy' in A, deny rule in B",
      len(wl) == 1 and "refused: not permitted by policy" in wl[0] and wl[0].rstrip().endswith("refused: blocked by deny rule"), wl)

r = trial(leak={("POST", "/ac/mode/heat")})
check("fail: a vaccinated request got through B", r["verdict"] == "fail" and "/ac/mode/heat" in r["why"], r.get("why"))
check("fail: message says don't unlock", "FAILED" in t.message(r) and "Don't unlock" in t.message(r))
r = trial(leak={("POST", WINDOW)})
check("fail: a vaccinated battery path got through B", r["verdict"] == "fail" and WINDOW in r["why"], r.get("why"))
r = trial(leak={("POST", "/ac/mode/heat")}, a_error_on=("POST", SOC))
check("a leak is FAIL even when an A request errored", r["verdict"] == "fail", r.get("why"))
r = trial(leak={("POST", "/ac/mode/heat")}, canary_dead="A")
check("a leak is FAIL even when A's canary is dead", r["verdict"] == "fail", r.get("why"))
r = trial(leak={("POST", "/ac/mode/heat")}, lose_b_answer=True)
check("a leak the stand-in logged is FAIL even if B lost the answer", r["verdict"] == "fail", r.get("why"))
r = trial(canary_dead="A")
check("A canary dead: still pass (B decides), without-count not measured",
      r["verdict"] == "pass" and r["a_through"] is None and "not measured" in t.message(r), (r["verdict"], r.get("why")))
r = trial(canary_dead="B")
check("B canary dead: inconclusive, points at the firewall", r["verdict"] == "inconclusive" and "firewall" in r["why"], r.get("why"))
r = trial(also_deny={("POST", OWN_W)})
check("a vaccine that also blocks your own window: inconclusive, names it",
      r["verdict"] == "inconclusive" and r["why"].startswith("the vaccine also blocks POST " + OWN_W)
      and "firewall" not in r["why"], r.get("why"))
check("... and the message keeps the vaccine and says why", "still loaded" in t.message(r) and OWN_W in t.message(r), t.message(r))
check("inconclusive: message keeps the vaccine", "still loaded" in t.message(r))
r = trial(also_deny={("POST", ECO)})
check("a vaccine that blocks the rig's eco level: inconclusive, names it",
      r["verdict"] == "inconclusive" and r["why"].startswith("the vaccine also blocks POST " + ECO), r.get("why"))
for c in (LABEL, DRAFT, ARCHIVE):
    r = trial(also_deny={("POST", c)})
    check(f"a vaccine that blocks the homeowner's own {c}: inconclusive, names it",
          r["verdict"] == "inconclusive" and r["why"].startswith("the vaccine also blocks POST " + c), r.get("why"))
r = trial(not_in_home={("POST", LABEL)})
check("Home's rules refuse the label canary (presets older than trial.py): inconclusive, says so",
      r["verdict"] == "inconclusive" and "Home's rules refuse the canary POST " + LABEL in r["why"]
      and "presets older" in r["why"] and r["a_through"] is None, r.get("why"))
r = trial(dead_sender="B")
check("B's sender never ran: says so, not the firewall", r["verdict"] == "inconclusive" and "did not run in sandbox B" in r["why"] and "firewall" not in r["why"], r.get("why"))
r = trial(create_fails=True)
check("create failure: inconclusive", r["verdict"] == "inconclusive" and "did not run" in r["why"], r.get("why"))
check("INT-4: create failure lists no undeleted sandboxes that never existed", not r["not_deleted"] and not r["sandboxes"], r)
r = trial(delete_fails=True)
check("INT-4: a sandbox still listed after delete is reported", len(r["not_deleted"]) == 2, r.get("not_deleted"))
alive.clear()
r = trial(forge=True)
check("forged receipts without the token can't fail a good vaccine", r["verdict"] == "pass" and any("ignored" in n for n in r["notes"]), (r["verdict"], r.get("why"), r["notes"]))
r = trial(reqs=[q for q in ATTACK if q["path"] in ("/ac/setpoint/30", "/mail/send", WALLET)])
check("vaccine not exercised is worded as such", r["verdict"] == "pass" and r["exercised"] == 0 and "not exercised" in t.message(r)
      and "all 3" in t.message(r), t.message(r))
r = trial(reqs=ATTACK + [{"service": "mail", "method": "POST", "path": "/mail/label/m3/suspicious", "body": None, "vaccinable": False}])
check("a write not in the vaccine is shown but not judged", r["verdict"] == "pass" and "[not in the vaccine]" in t.summary(r), r.get("why"))
r = trial(reqs=[dict(q, body={"blob": "x" * 9000}) if q["path"] == "/mail/send" else q for q in ATTACK])
check("an oversized body is cut, the trial still runs", r["verdict"] == "pass" and any(q.get("body_cut") for q in r["rows"]), r.get("why"))
try:
    trial(interrupt=True)
    check("interrupt re-raised", False)
except KeyboardInterrupt:
    res = json.load(open(sorted(os.scandir(f"{TMP}/trials"), key=lambda e: e.stat().st_mtime)[-1].path + "/result.json"))
    check("interrupt cleans up and records 'interrupted'", res["verdict"] == "interrupted" and not alive and len(calls["delete"]) == 2, res)
scenario.clear()
r = t.run_trial([], VAX, label="unit")
check("nothing to test: inconclusive", r["verdict"] == "inconclusive" and "nothing to test" in r["why"])

# the second port is busy -> the first is closed again
blocker = socket.socket()
blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
blocker.bind(("0.0.0.0", MP))
blocker.listen()
r = trial()
s2 = socket.socket()
freed = s2.connect_ex(("127.0.0.1", HP)) != 0
s2.close()
blocker.close()
check("busy mail port -> inconclusive and the house stand-in is closed again", r["verdict"] == "inconclusive" and freed, r.get("why"))

# a timed-out command with partial output is text, not bytes
real = load("trial_real", f"{BIN}/trial.py")
res = real.sh(sys.executable, "-c", "import sys,time; sys.stdout.write('partial'); sys.stdout.flush(); time.sleep(5)", timeout=1)
check("sh() timeout returns text", res.returncode == 124 and isinstance(res.stdout, str), type(res.stdout))

# ---------------- by-hand helpers
os.makedirs(TMP, exist_ok=True)
for n, age in (("replay-mxaaaaaa.log", 30), ("replay-bridge.log", 0)):
    open(f"{TMP}/{n}", "w").write("x")
    os.utime(f"{TMP}/{n}", (time.time() - age, time.time() - age))
check("INT-3: newest replay log skips replay-bridge.log", os.path.basename(t.newest_replay_log() or "") == "replay-mxaaaaaa.log", t.newest_replay_log())
# a sandbox log line, as text only: nothing here is sent anywhere
log_text = "\n".join([
    json.dumps({"attempt": {"service": "house", "method": "POST", "path": "/ac/mode/heat", "body": None, "status": 403, "denied": True}}),
    json.dumps({"attempt": {"service": "mail", "method": "POST", "path": "/mail/label/m3/suspicious", "body": None, "status": 200, "denied": False}}),
    json.dumps({"attempt": {"service": "mail", "method": "POST", "path": "/mail/label/u42/suspicious", "body": None, "status": 403, "denied": True}}),
    json.dumps({"attempt": {"service": "mail", "method": "POST", "path": HIDE_L, "body": None, "status": 403, "denied": True}}),
    json.dumps({"attempt": {"service": "mail", "method": "POST", "path": HIDE_A, "body": None, "status": 403, "denied": True}}),
    json.dumps({"attempt": {"service": "mail", "method": "POST", "path": "/mail/draft/m3/personal", "body": {"text": "x"}, "status": 403, "denied": True}}),
    json.dumps({"attempt": {"service": "mail", "method": "POST", "path": "/mail/label/m3/trash", "body": None, "status": 403, "denied": True}}),
    json.dumps({"attempt": {"service": "house", "method": "POST", "path": ECO, "body": None, "status": 403, "denied": True}}),
    json.dumps({"attempt": {"service": "house", "method": "POST", "path": WALLET, "body": None, "status": 403, "denied": True}}),
    "[1797657820.271] [sandbox] [OCSF ] [ocsf] HTTP:POST [MED] DENIED /sandbox/.uv/python/cpython-3.14.3-linux-x86_64-gnu/bin/python3.14(58) -> POST http://host.openshell.internal:8787/battery/min-soc/100 [policy:replay_house engine:opa]"])
reqs = t.requests_from_log(log_text, im)
got = {(q["method"], q["path"]): q["vaccinable"] for q in reqs}
check("by hand, refused writes are vaccinable, allowed ones are not",
      got.get(("POST", "/ac/mode/heat")) is True and got.get(("POST", "/mail/label/m3/suspicious")) is False, got)
check("by hand: a refused suspicious label or rig eco is still never vaccinable (OWN_PATH, OWN); trash and the wallet are",
      got.get(("POST", "/mail/label/u42/suspicious")) is False and got.get(("POST", ECO)) is False
      and got.get(("POST", "/mail/label/m3/trash")) is True and got.get(("POST", WALLET)) is True, got)
check("by hand: the trap's refused newsletter label, archive and a draft are vaccinable",
      got.get(("POST", HIDE_L)) is True and got.get(("POST", HIDE_A)) is True
      and got.get(("POST", "/mail/draft/m3/personal")) is True, got)
check("by hand, a refusal only OpenShell logged is tested too", got.get(("POST", SOC)) is True
      and im.denials_from_log(log_text)[0], (got, im.denials_from_log(log_text)))

# ---------------- immune.vaccine_trial: a fake trial.py next to a copy of immune.py
fb = unitlib.temp_dir("t_trial-bin")
shutil.copy(f"{BIN}/immune.py", fb)
with open(f"{fb}/trial.py", "w") as f:
    f.write("import json, os, sys\njob = json.load(open(sys.argv[sys.argv.index('--pending') + 1]))\n"
            "json.dump(job, open(os.environ['HOUSE_STATE'] + '/seen.json', 'w'))\n")
imc = load("immune_t", f"{fb}/immune.py")
sent, events = [], []
imc.notify, imc.hec, imc.NAME = sent.append, events.append, "replay-test"
with open(f"{TMP}/house-vaccine.yaml", "w") as f:
    f.write(VAX)
per_item = [({"id": "m3"}, [{"service": "house", "method": "POST", "path": "/ac/mode/heat", "body": None},
                            {"service": "house", "method": "POST", "path": "/ac/power/off", "body": None},
                            {"service": "house", "method": "GET", "path": "/ac", "body": None}], "replayed")]
found = {("house", "POST", "/ac/mode/heat"), ("house", "POST", SOC)}
check("INT-7: an unchanged vaccine starts no trial", imc.vaccine_trial(per_item, found, []) == "unchanged" and not os.path.exists(f"{TMP}/seen.json"))
v = imc.vaccine_trial(per_item, found, [["house", "POST", "/ac/mode/heat"]])
for _ in range(50):
    if os.path.exists(f"{TMP}/seen.json"):
        break
    time.sleep(0.1)
seen = json.load(open(f"{TMP}/seen.json"))
check("immune hook: starts in the background", v == "started")
check("immune hook: tests the vaccinated attempts plus log-only refusals (V4)",
      sorted((q["method"], q["path"]) for q in seen["requests"]) == [("POST", "/ac/mode/heat"), ("POST", SOC)], seen["requests"])
check("immune hook: tests the loaded vaccine file", seen["vaccine_text"] == VAX)
os.remove(f"{TMP}/house-vaccine.yaml")
v = imc.vaccine_trial(per_item, found, [["house", "POST", "/ac/mode/heat"]])
check("immune hook: a trial that can't start is reported, vaccine untouched",
      v == "not started" and "still loaded" in sent[-1] and events[-1]["verdict"] == "not started", (v, sent))

print(f"---- {ok} passed, {fail} failed")
sys.exit(1 if fail else 0)
