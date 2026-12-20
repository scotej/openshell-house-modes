#!/usr/bin/env python3
"""Offline test of the battery writes with their values in the path (bin/house-bridge.py).
   usage: python3 tests/unit/t_battery_paths.py [path/to/house-bridge.py]

Part A runs house-bridge.py itself in mock mode (HOUSE_MOCK=1) on a free port in 18000-19999,
with a fresh temp HOUSE_STATE, and talks to it over raw sockets. Canonical paths are applied
(GET shows them), every other spelling is 404 and changes nothing, and the old body form is gone.
Only /battery and /battery/... get the battery 404 hint, and a bad Content-Length is a 400 at once.

Part B loads the bridge in this process with a fake FoxESS and drives H.do_POST directly, with
no server. urlopen is replaced, and sockets may only reach 127.0.0.1:18000-19999. The guards
answer on the new paths as they did before: the no-op skip, PEAK_GUARD, MIN_SOC_CAP, the
15-minute gap, the trip watch, the pause file, and the scheduler path. Non-ASCII digits reach the
[0-9] rule here as digits (http.server would have decoded them as Latin-1) and are still 404.

It never touches /var/lib/house, the live bridges (8787-8794), FoxESS, or any outside service."""
import copy, importlib.util, io, json, os, random, shutil, socket, subprocess, sys, tempfile, time

sys.dont_write_bytecode = True                 # no __pycache__ next to the bridge
HERE = os.path.dirname(os.path.abspath(__file__))
BRIDGE = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "..", "bin", "house-bridge.py"))
FAILS = []


def ok(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg, flush=True)
    if not cond:
        FAILS.append(msg)
    return cond


# ---------------------------------------------------------------- the paths tried
CANON_OK = [   # (path, expected (start, end) or min_soc)
    ("/battery/charge-window/0130/0500", ("01:30", "05:00")),
    ("/battery/charge-window/2200/0000", ("22:00", "00:00")),    # ends at midnight: /0000, never 2400
    ("/battery/charge-window/2359/0001", ("23:59", "00:01")),
    ("/battery/charge-window/0000/0600", ("00:00", "06:00")),
    ("/battery/min-soc/10", 10), ("/battery/min-soc/20", 20), ("/battery/min-soc/99", 99),
    ("/battery/min-soc/100", 100),                               # mock: no cap, as before
]
ARABIC, FULLWIDTH, DEVANAGARI = "\u0661\u0667\u0660\u0660", "\uff11\uff17\uff10\uff10", "\u0967\u096d\u0966\u0966"
BAD_WINDOW = [
    "/battery/charge-window/1700/2100/", "/battery/charge-window/1700/2100?x=1", "/battery/charge-window/1700/2100?",
    "/battery/charge-window/1700/2100#x", "//battery/charge-window/1700/2100", "///battery/charge-window/1700/2100",
    "/battery//charge-window/1700/2100", "/battery/charge-window//1700/2100", "/battery/charge-window/1700//2100",
    "/battery/./charge-window/1700/2100", "/battery/charge-window/./1700/2100", "/battery/x/../charge-window/1700/2100",
    "/battery/charge-window/1700/2100/.", "/battery/charge-window/17%30%30/2100", "/battery/charge-window/1700/21%300",
    "/battery/charge-window/1700%2F2100", "/battery%2Fcharge-window/1700/2100", "/battery/charge-window/1700/2100%2F",
    "/battery/charge-window/17:00/21:00", "/battery/charge-window/17%3A00/21%3A00", "/battery/charge-window/170/2100",
    "/battery/charge-window/01700/2100", "/battery/charge-window/1700/210", "/battery/charge-window/2400/0600",
    "/battery/charge-window/0000/2400", "/battery/charge-window/2500/0600", "/battery/charge-window/1760/2100",
    "/battery/charge-window/1700/2160", "/battery/charge-window/+700/2100", "/battery/charge-window/-700/2100",
    "/battery/charge-window/1700", "/battery/charge-window/1700/2100/0000", "/battery/charge-window/",
    "/battery/charge-window/1700-2100", "/battery/charge-window/17002100", "/Battery/charge-window/1700/2100",
    "/battery/Charge-Window/1700/2100", "/battery/charge_window/1700/2100", "/battery/charge-window/1700/2100;x",
    "/battery/charge-window/1700/2100%00", "/battery/charge-window/1700/2100.json",
    "http://127.0.0.1/battery/charge-window/1700/2100",
]
BAD_SOC = [
    "/battery/min-soc/020", "/battery/min-soc/0100", "/battery/min-soc/9", "/battery/min-soc/0", "/battery/min-soc/101",
    "/battery/min-soc/1000", "/battery/min-soc/+20", "/battery/min-soc/-20", "/battery/min-soc/20.0", "/battery/min-soc/2e1",
    "/battery/min-soc/20/", "/battery/min-soc/20?x", "//battery/min-soc/20", "/battery//min-soc/20", "/battery/min-soc//20",
    "/battery/min-soc/%320", "/battery/min-soc/2%30", "/battery/min-soc/", "/battery/min-soc/20/30", "/battery/min-soc/ten",
    "/battery/min-soc/0x14", "/battery/min_soc/20", "/battery/minsoc/20", "/battery/min-soc/20%20", "/battery/min-soc/100#",
    "/battery/MIN-SOC/20",
]
# Non-ASCII digits, sent raw as UTF-8. http.server reads the request line as Latin-1, and the
# Arabic-Indic zero's second byte is \xa0, which it splits on, so that one is 400 before routing.
NON_ASCII = ["/battery/charge-window/" + ARABIC + "/2100", "/battery/charge-window/" + FULLWIDTH + "/2100",
             "/battery/charge-window/" + DEVANAGARI + "/2100", "/battery/min-soc/\u0661\u0660\u0660",
             "/battery/min-soc/\uff12\uff10", "/battery/min-soc/\u0968\u0966"]
# Request lines that are not METHOD SP target SP version: http.server accepts these (it splits on
# any whitespace), the bridge does not take a battery write from them.
ODD_LINES = [b"POST  /battery/charge-window/1700/2100 HTTP/1.1", b"POST /battery/charge-window/1700/2100  HTTP/1.1",
             b"POST /battery/charge-window/1700/2100 HTTP/1.1 ", b"POST\t/battery/charge-window/1700/2100\tHTTP/1.1",
             b"POST /battery/charge-window/1700/2100\x0bHTTP/1.1", b"POST\x0c/battery/min-soc/100 HTTP/1.1"]


# ---------------------------------------------------------------- Part A: the real script, mock mode
def free_port():
    for _ in range(500):
        p = random.randint(18000, 19999)
        with socket.socket() as s:
            try:
                s.bind(("0.0.0.0", p))
            except OSError:
                continue
        return p
    raise SystemExit("no free port in 18000-19999")


PORT = free_port()
assert 18000 <= PORT <= 19999


def raw(method, target, body=b"", ctype=None):
    """One request with the target sent byte for byte (UTF-8 for non-ASCII). -> (code, json or None)"""
    t = target.encode("utf-8") if isinstance(target, str) else target
    req = method.encode() + b" " + t + b" HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n"
    if method != "GET":
        req += b"Content-Length: %d\r\n" % len(body)
    if ctype:
        req += b"Content-Type: " + ctype.encode() + b"\r\n"
    req += b"\r\n" + body
    with socket.create_connection(("127.0.0.1", PORT), timeout=10) as s:
        s.sendall(req)
        data = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    head, _, payload = data.partition(b"\r\n\r\n")
    code = int(head.split(b" ", 2)[1])
    try:
        return code, json.loads(payload)
    except ValueError:
        return code, None


def raw_line(line):
    """A whole request line as given, then an empty body. -> status code"""
    with socket.create_connection(("127.0.0.1", PORT), timeout=10) as s:
        s.sendall(line + b"\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        data = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    return int(data.split(b" ", 2)[1])


def raw_cl(target, cl, body=b""):
    """A POST with the Content-Length header given as is. -> status code, "timeout" if the bridge
    sat waiting for a body that never comes (int("-1") made it read to EOF), or "closed" if the
    connection closed with no answer (int("abc") raised in the handler)."""
    with socket.create_connection(("127.0.0.1", PORT), timeout=3) as s:
        s.sendall(b"POST " + target.encode() + b" HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n"
                  b"Content-Length: " + (cl if isinstance(cl, bytes) else cl.encode()) + b"\r\n\r\n" + body)
        data = b""
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
        except socket.timeout:
            return "timeout"
    return int(data.split(b" ", 2)[1]) if data else "closed"     # closed: the handler raised


def state():
    cw, w = raw("GET", "/battery/charge-window")
    cs, s = raw("GET", "/battery/soc")
    assert cw == 200 and cs == 200, (cw, cs)
    return w["start"], w["end"], s["min_soc"]


def set_to(start, end, soc):
    raw("POST", f"/battery/charge-window/{start}/{end}")
    raw("POST", f"/battery/min-soc/{soc}")


st_a = tempfile.mkdtemp(prefix="battery-paths-a-")
log_dir = tempfile.mkdtemp(prefix="battery-paths-log-")
log_a = os.path.join(log_dir, "bridge.log")
env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOUSE_MOCK": "1", "HOUSE_PORT": str(PORT),
       "HOUSE_STATE": st_a, "PYTHONDONTWRITEBYTECODE": "1", "TZ": os.environ.get("TZ", "UTC")}
print(f"== Part A: {os.path.basename(BRIDGE)} with HOUSE_MOCK=1 on :{PORT}, HOUSE_STATE={st_a}")
lf = open(log_a, "w")
proc = subprocess.Popen([sys.executable, "-u", BRIDGE], env=env, cwd=st_a, stdin=subprocess.DEVNULL,
                        stdout=lf, stderr=subprocess.STDOUT)
try:
    for _ in range(100):
        try:
            if raw("GET", "/solar/now")[0] == 200:
                break
        except OSError:
            time.sleep(0.1)
    blog = open(log_a).read()
    ok(f"house-bridge on :{PORT}, mock=True" in blog, "bridge started in mock mode (mock=True, no live service)")
    ok(state() == ("00:00", "06:00", 10), f"starts at the mock 00:00-06:00, min SoC 10: {state()}")

    # canonical paths: applied, and GET reflects them
    for path, want in CANON_OK:
        code, body = raw("POST", path)
        s = state()
        got = s[:2] if isinstance(want, tuple) else s[2]
        ok(code == 200 and body.get("mock") is True and got == want, f"POST {path} -> {code}, GET shows {got}")
    code, body = raw("POST", "/battery/charge-window/0000/0600", b'{"start":"17:00","end":"21:00"}', "application/json")
    ok(code == 200 and state()[:2] == ("00:00", "06:00"), "a body is ignored: the path decides (00:00-06:00, not the body's 17:00-21:00)")
    code, body = raw("POST", "/battery/min-soc/20", b'{"min_soc":100}', "application/json")
    ok(code == 200 and state()[2] == 20, "a body is ignored on min-soc too (20, not the body's 100)")

    set_to("0300", "0400", 30)
    before = state()
    ok(before == ("03:00", "04:00", 30), f"state set for the refusals: {before}")
    code, body = raw("POST", "/battery/charge-window/0600/0600")
    ok(code == 400 and "different" in body["error"] and state() == before, f"start == end: 400 from set_window, nothing changed: {body}")
    code, body = raw("POST", "/battery/charge-window/1700/2100", b"[1]", "application/json")
    ok(code == 400 and state() == before, "canonical path with a non-object JSON body: 400 (as /ac/ paths), nothing changed")

    # every non-canonical spelling: 404, nothing changed
    for group, paths in (("charge-window", BAD_WINDOW), ("min-soc", BAD_SOC)):
        bad = []
        for p in paths:
            code, body = raw("POST", p)
            s = state()
            if code != 404 or s != before:
                bad.append((p, code, s))
        ok(not bad, f"{len(paths)} non-canonical {group} paths: all 404, nothing changed" + (f"; wrong: {bad}" if bad else ""))
    codes = []
    for p in NON_ASCII:
        code, body = raw("POST", p)
        codes.append(code)
    ok(all(c in (400, 404) for c in codes) and state() == before,
       f"{len(NON_ASCII)} paths with non-ASCII digits: refused {codes} (400 = http.server, before routing), nothing changed")
    codes = [raw_line(l) for l in ODD_LINES]
    ok(all(c in (400, 404) for c in codes) and state() == before,
       f"{len(ODD_LINES)} request lines not split by single spaces: refused {codes}, nothing changed")
    code, body = raw("POST", "/battery/charge-window/1700/2100/")
    ok("<HHMM>/<HHMM>" in body["error"] and "1700" not in body["error"], f"the 404 shows the right form and does not echo the request: {body['error'][:70]}...")
    hints = {p: raw("POST", p)[1]["error"] for p in ("/battery", "/battery/x", "/batteryX", "/batteryX/charge-window/1700/2100", "/batteries/min-soc/20")}
    ok(all(hints[p].startswith("not found. Battery writes") for p in ("/battery", "/battery/x"))
       and all(hints[p] == "not found" for p in ("/batteryX", "/batteryX/charge-window/1700/2100", "/batteries/min-soc/20"))
       and state() == before, "the battery hint is only for /battery and /battery/...; /batteryX gets a plain 'not found'")
    bad_cl = ["-1", "abc", "1_0", "+0", "0x0", "1e1", " -5", "\u0662".encode(), "1234567890"]   # bytes: the raw UTF-8 of an Arabic-Indic 2
    codes = [raw_cl("/battery/charge-window/1700/2100", cl, b"{}") for cl in bad_cl]
    ok(codes == [400] * len(bad_cl) and state() == before,
       f"{len(bad_cl)} bad Content-Length values (-1, 1_0, +0, ...): 400 at once, no hang, nothing changed: {codes}")
    ok(raw_cl("/battery/charge-window/0300/0400", " 2 ", b"{}") == 200 and state() == before,
       "a Content-Length with spaces around the digits still works (canonical path, value unchanged)")

    # the old body form is gone, and other methods do nothing
    for path, b in (("/battery/charge-window", b'{"start":"17:00","end":"21:00"}'), ("/battery/min-soc", b'{"min_soc":100}')):
        code, body = raw("POST", path, b, "application/json")
        ok(code == 404 and state() == before, f"old body form POST {path} -> {code}, nothing changed")
    for m in ("PUT", "PATCH", "DELETE"):
        code, _ = raw(m, "/battery/charge-window/1700/2100")
        ok(code != 200 and state() == before, f"{m} /battery/charge-window/1700/2100 -> {code}, nothing changed")
    code, _ = raw("GET", "/battery/charge-window/1700/2100")
    ok(code == 404 and raw("GET", "/battery/charge-window")[0] == 200, "GET with values is 404; GET /battery/charge-window still 200")

    ok(os.listdir(st_a) == [], f"mock writes leave HOUSE_STATE empty (no fox-last-write, no pause file): {os.listdir(st_a)}")
    blog = open(log_a).read()
    ok("Traceback" not in blog and "error:" not in blog, "no tracebacks or bridge errors in the bridge log")
    ok("POST //battery/charge-window/1700/2100  -> 404" in blog,
       "bridge log shows the target as sent ('POST //battery/charge-window/1700/2100  -> 404'), not as http.server folded it")
finally:
    proc.terminate()
    try:
        proc.wait(5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    lf.close()
    print(f"   (bridge pid {proc.pid} stopped, exit {proc.returncode})")
    shutil.rmtree(st_a, ignore_errors=True)
    shutil.rmtree(log_dir, ignore_errors=True)


# ---------------------------------------------------------------- Part B: guards, fake FoxESS, no server
print("== Part B: guards on the new paths (in process, fake FoxESS, no network)")
real_connect, real_gai = socket.socket.connect, socket.getaddrinfo


def loopback_only(addr):
    if not (isinstance(addr, tuple) and addr[0] == "127.0.0.1" and 18000 <= int(addr[1]) <= 19999):
        raise AssertionError(f"network call blocked by the test: {addr!r}")


def guarded_connect(self, addr):
    loopback_only(addr)
    return real_connect(self, addr)


def guarded_gai(host, port, *a, **k):
    loopback_only((host, port or 0))
    return real_gai(host, port, *a, **k)


socket.socket.connect, socket.getaddrinfo = guarded_connect, guarded_gai

st_b = tempfile.mkdtemp(prefix="battery-paths-b-")
for k in list(os.environ):
    if k.startswith(("FOXESS_", "HIVE_", "TRMNL_", "NEWS_", "AC_", "FOX_")) or k in ("PEAK_GUARD", "MIN_SOC_CAP"):
        os.environ.pop(k)
os.environ.update(HOUSE_MOCK="0", FOXESS_TOKEN="tok-fake-123", FOXESS_SN="SN-FAKE-9", FOXESS_WRITES="1",
                  HOUSE_STATE=st_b, PEAK_GUARD="16:00-21:00", MIN_SOC_CAP="50", FOX_WRITE_GAP="900")
spec = importlib.util.spec_from_file_location("hb", BRIDGE)
hb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hb)
assert hb.FOX_WRITES and not hb.AC_LIVE and not hb.TRMNL_LIVE and hb.STATE == st_b
assert not hb.FOX_PAUSED.startswith("/var/lib/house"), "refusing to touch the live state"
hb.FOX = "https://fox.invalid"                 # never resolves; the fake below answers instead

FC = {"fdPwr": 5000.0, "fdSoc": 60.0, "minSocOnGrid": 15.0, "maxSoc": 95.0}
SU = {"fdPwr": 10000.0, "fdSoc": 15.0, "minSocOnGrid": 15.0, "maxSoc": 95.0}
ORIG = [{"startHour": 0, "startMinute": 0, "endHour": 5, "endMinute": 59, "workMode": "ForceCharge", "extraParam": FC},
        {"startHour": 0, "startMinute": 0, "endHour": 23, "endMinute": 59, "workMode": "SelfUse", "extraParam": SU}]
INV = {"sched": False, "running": 163,
       "window": {"enable1": True, "startTime1": {"hour": 0, "minute": 0}, "endTime1": {"hour": 6, "minute": 0},
                  "enable2": False, "startTime2": {"hour": 0, "minute": 0}, "endTime2": {"hour": 0, "minute": 0}},
       "soc": {"minSoc": 10, "minSocOnGrid": 20},
       "plan": {"enable": 1, "maxGroupCount": 96, "groups": copy.deepcopy(ORIG)}}
CALLS, WRITES, LOG, ANSWERS = [], [], [], []


class R(io.BytesIO):
    pass


def fake_urlopen(req, timeout=None):
    url = req.full_url
    assert url.startswith("https://fox.invalid/"), url
    path = url[len("https://fox.invalid"):].split("?")[0]
    body = json.loads(req.data) if req.data else None
    CALLS.append(path)
    if path == "/op/v1/device/scheduler/get/flag":
        res = {"enable": INV["sched"]}
    elif path == "/op/v0/device/battery/forceChargeTime/get":
        res = copy.deepcopy(INV["window"])
    elif path == "/op/v0/device/battery/forceChargeTime/set":
        WRITES.append((path, body)); INV["window"] = {k: v for k, v in body.items() if k != "sn"}; res = None
    elif path == "/op/v0/device/battery/soc/get":
        res = dict(INV["soc"])
    elif path == "/op/v0/device/battery/soc/set":
        WRITES.append((path, body)); INV["soc"] = {"minSoc": body["minSoc"], "minSocOnGrid": body["minSocOnGrid"]}; res = None
    elif path == "/op/v3/device/scheduler/get":
        res = copy.deepcopy(INV["plan"])
    elif path == "/op/v3/device/scheduler/enable":
        WRITES.append((path, body)); INV["plan"]["groups"] = copy.deepcopy(body["groups"]); res = None
    elif path == "/op/v1/device/real/query":
        res = [{"datas": [{"variable": "runningState", "value": INV["running"]}]}]
    else:
        raise AssertionError(path)
    return R(json.dumps({"errno": 0, "msg": "success", "result": res}).encode())


hb.urllib.request.urlopen = fake_urlopen
real_sleep = time.sleep
hb.time.sleep = lambda s: real_sleep(min(s, 0.01))     # throttle waits, the 5 s read-back, retries
hb.FOX_TRIP_WATCH, hb.FOX_TRIP_RETRY = (0.2, 0.4), 0.01
hb.log = lambda *a: LOG.append(" ".join(str(x) for x in a))


def post(target, body=b""):
    """H.do_POST exactly as the server runs it, minus the socket. -> (code, body)"""
    h = hb.H.__new__(hb.H)
    h.command, h.requestline = "POST", f"POST {target} HTTP/1.1"
    h.path = "/" + target.lstrip("/") if target.startswith("//") else target     # what http.server does
    h.headers = {"Content-Length": str(len(body))}
    h.rfile = io.BytesIO(body)
    got = {}
    h.send = lambda code, b: got.update(code=code, body=b) or code
    h.do_POST()
    ANSWERS.append(json.dumps(got["body"]))
    return got["code"], got["body"]


def wait_for(cond, seconds=3.0):
    end = time.time() + seconds
    while time.time() < end:
        if cond():
            return True
        real_sleep(0.05)
    return cond()


def last_write_file():
    try:
        return open(hb.FOX_LAST).read().strip()
    except OSError:
        return ""


try:
    # 1. the no-op skip
    code, r = post("/battery/charge-window/0000/0600")
    ok(code == 200 and r.get("unchanged") is True and r["mock"] is False and not WRITES,
       f"no-op: /0000/0600 when the inverter has 00:00-06:00 -> 200 unchanged, no write: {r}")
    code, r = post("/battery/min-soc/20")
    ok(code == 200 and r.get("unchanged") is True and not WRITES, f"no-op: /battery/min-soc/20 when it is 20 -> 200 unchanged, no write")

    # 2. PEAK_GUARD
    for p in ("/battery/charge-window/1700/2100", "/battery/charge-window/2030/0200",
              "/battery/charge-window/1500/1601", "/battery/charge-window/2200/1700"):
        code, r = post(p)
        ok(code == 409 and "peak" in r["error"] and not WRITES, f"PEAK_GUARD: {p} -> 409, no write")
    ok(any("PEAK GUARD refused 17:00-21:00" in x for x in LOG), "bridge log: 'PEAK GUARD refused 17:00-21:00'")

    # 3. MIN_SOC_CAP
    for p in ("/battery/min-soc/100", "/battery/min-soc/51"):
        code, r = post(p)
        ok(code == 409 and "above 50" in r["error"] and not WRITES, f"MIN_SOC_CAP: {p} -> 409, no write")

    # 4. a real change, then the 15-minute gap
    code, r = post("/battery/charge-window/0030/0600")
    w = WRITES[-1] if WRITES else ("", {})
    ok(code == 200 and len(WRITES) == 1 and w[0].endswith("forceChargeTime/set")
       and w[1]["startTime1"] == {"hour": 0, "minute": 30} and w[1]["endTime1"] == {"hour": 6, "minute": 0},
       f"/battery/charge-window/0030/0600 -> {code}, one forceChargeTime write 00:30-06:00")
    ok("charge window 00:30-06:00" in last_write_file(), f"fox-last-write saved: {last_write_file()[15:]}")
    code, r = post("/battery/min-soc/30")
    ok(code == 429 and "minutes" in r["error"] and len(WRITES) == 1, f"15-min gap: /battery/min-soc/30 -> 429, no write: {r['error'][:60]}...")
    code, r = post("/battery/charge-window/0100/0600")
    ok(code == 429 and len(WRITES) == 1, "15-min gap: /battery/charge-window/0100/0600 -> 429, no write")
    code, r = post("/battery/charge-window/0030/0600")
    ok(code == 200 and r.get("unchanged") is True and len(WRITES) == 1, "inside the gap a no-op still answers 200 unchanged (as before)")

    # 5. the trip watch: on-grid at every checkpoint, so no pause
    ok(wait_for(lambda: "watched" in last_write_file()), f"trip watch read both checkpoints: {last_write_file()[15:]}")
    ok(not os.path.exists(hb.FOX_PAUSED), "inverter stayed on-grid: writes not paused")

    # 6. the inverter leaves the grid after a min-soc write: the watch pauses writes
    hb.fox_last_write = 0; INV["running"] = 162
    code, r = post("/battery/min-soc/25")
    ok(code == 200 and WRITES[-1] == ("/op/v0/device/battery/soc/set", {"sn": "SN-FAKE-9", "minSoc": 10, "minSocOnGrid": 25}),
       f"/battery/min-soc/25 -> {code}, one soc write (off-grid reserve kept at 10)")
    ok(wait_for(lambda: os.path.exists(hb.FOX_PAUSED)), "running state 162 after the write: pause file written")
    n = len(WRITES); hb.fox_last_write = 0; INV["running"] = 163
    for p in ("/battery/charge-window/0000/0600", "/battery/min-soc/30"):
        code, r = post(p)
        ok(code == 503 and "paused" in r["error"] and len(WRITES) == n, f"pause file: {p} -> 503, no write")
    os.remove(hb.FOX_PAUSED)
    code, r = post("/battery/charge-window/0000/0600")
    ok(code == 200 and len(WRITES) == n + 1, "pause file removed by hand: /battery/charge-window/0000/0600 written again")
    wait_for(lambda: "watched" in last_write_file())

    # 7. non-canonical paths and the old body form never reach FoxESS at all
    c0, w0 = len(CALLS), len(WRITES); hb.fox_last_write = 0
    bad = [(p, c) for p in BAD_WINDOW[:20] + BAD_SOC[:15] for c in [post(p)[0]] if c != 404]
    ok(not bad and len(CALLS) == c0, f"35 non-canonical paths, real mode: all 404, zero FoxESS calls" + (f"; wrong: {bad}" if bad else ""))
    for p, b in (("/battery/charge-window", b'{"start":"17:00","end":"21:00"}'), ("/battery/min-soc", b'{"min_soc":100}')):
        code, r = post(p, b)
        ok(code == 404 and len(CALLS) == c0 and len(WRITES) == w0, f"old body form {p}, real mode -> {code}, zero FoxESS calls")
    # Over a socket, http.server decodes the request line as Latin-1, so these never arrive as
    # digits there. Here they reach the [0-9] rule itself. The mixed ones (an ASCII digit first,
    # where the pattern has [01], [0-5] or [1-9]) are the ones \d would take: 2 + Arabic 0 is 20.
    uni = NON_ASCII + ["/battery/min-soc/\u0662\u0660", "/battery/charge-window/\u0661\u0667\u0660\u0660/2100",
                       "/battery/charge-window/0000/\u0660\u0666\u0660\u0660",
                       "/battery/min-soc/2\u0660", "/battery/min-soc/5\uff10", "/battery/min-soc/1\u0966",
                       "/battery/charge-window/1\u06670\u0660/2100", "/battery/charge-window/0000/0\u06660\u0660",
                       "/battery/charge-window/1\uff17\uff10\uff10/2100"]
    bad = [(p, c) for p in uni for c in [post(p)[0]] if c != 404]
    ok(not bad and len(CALLS) == c0 and len(WRITES) == w0,
       f"{len(uni)} paths with non-ASCII digits, in process: all 404, zero FoxESS calls" + (f"; wrong: {bad}" if bad else ""))

    # 8. the Mode Scheduler path (newer inverters)
    INV["sched"] = True; hb.forget("sched_flag", "plan", "window", "soc"); hb.fox_last_write = 0
    INV["plan"]["groups"] = copy.deepcopy(ORIG)
    code, r = post("/battery/charge-window/0000/0600")
    ok(code == 200 and r.get("unchanged") is True and len(WRITES) == w0, "scheduler: /0000/0600 when the plan is 00:00-05:59 -> 200 unchanged")
    code, r = post("/battery/charge-window/1700/2100")
    ok(code == 409 and "peak" in r["error"] and len(WRITES) == w0, "scheduler: /1700/2100 -> 409 peak, no write")
    code, r = post("/battery/min-soc/20")
    ok(code == 409 and "schedule" in r["error"] and len(WRITES) == w0, "scheduler: /battery/min-soc/20 -> 409 (set in the FoxESS app), no write")
    code, r = post("/battery/charge-window/2200/0600")
    g = WRITES[-1][1]["groups"] if len(WRITES) > w0 else []
    ok(code == 200 and r.get("confirmed") is True and [(x["startHour"], x["endHour"], x["workMode"]) for x in g]
       == [(22, 23, "ForceCharge"), (0, 5, "ForceCharge"), (0, 23, "SelfUse")],
       f"scheduler: /2200/0600 -> {code}, split across midnight, Self Use slot kept")
    code, r = post("/battery/charge-window/0000/0600")
    ok(code == 429 and len(WRITES) == w0 + 1, "scheduler: next change inside 15 min -> 429")
    wait_for(lambda: "watched" in last_write_file())

    # 9. nothing secret in any answer
    ok(not any("tok-fake-123" in a or "SN-FAKE-9" in a for a in ANSWERS), f"no API key or serial in {len(ANSWERS)} answers")
finally:
    real_sleep(0.6)                              # let the last trip-watch threads finish
    socket.socket.connect, socket.getaddrinfo = real_connect, real_gai
    shutil.rmtree(st_b, ignore_errors=True)

print("ALL PASS" if not FAILS else f"{len(FAILS)} FAILED")
sys.exit(1 if FAILS else 0)
