"""The mining rig: house-bridge.py's /rig routes against a fake HiveOS, the rig SIEM events against
the Falcon rules, and house-mode.py's rig stop after a lockdown.
usage: python3 tests/unit/t_rig.py [bin dir]       (default: the repo's bin/)

A fake HiveOS (HTTP on 127.0.0.1, a scratch port in 18000-19999) answers the bridge, which is
pointed at it with HIVE_API. Requests to the bridge go through its handler over a socketpair.
The clock is injected (local_minute), so nothing depends on the time of day. The fake HiveOS
sends miner, algorithm, coin, pool, payout and flight-sheet fields with made-up names, and none
may come out of the bridge. house-mode's lockdown runs with a fake NemoClaw against fake bridges
on scratch ports (and once against this bridge in mock mode)."""
import fnmatch, importlib.util, json, os, re, subprocess, sys, threading, time, types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.dont_write_bytecode = True                 # no __pycache__ in tests/unit or bin/
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unitlib

BIN = unitlib.setup("t_rig")
REPO = os.path.abspath(os.path.join(BIN, ".."))
for k in ("http_proxy", "https_proxy", "all_proxy", "no_proxy"):     # loopback calls go direct
    os.environ.pop(k, None); os.environ.pop(k.upper(), None)
R = []


def check(label, cond, extra=""):
    R.append(bool(cond)); print(("PASS " if cond else "FAIL ") + label + (f"   [{extra}]" if extra and not cond else ""), flush=True)


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m); return m


# ------------------------------------------------------------------ fake HiveOS
FARM, WORKER_ID, TOKEN = 123, 7, "hive-fake-token-9"
# Made-up names in every field the bridge must never pass on (none is a real miner or pool).
NAMES = ("FAKEMINER-Q7", "FAKEALGO-Z9", "FAKECOIN", "FAKEDALGO", "FAKEDCOIN", "FS-NAME-X", "pool.example",
         "ATK-WALLET-7F3A", "FAKE-GPU-MODEL", "rig-FAKE-NAME", "fakeminer_q7")
WORDS = ("miner", "algo", "coin", "pool", "wallet", "payout", "flight")
HIVE = {"worker": {}, "fail": {}, "calls": []}


def worker(hash_khs=123419000, limit="360", online=True, problems=("overheat", "fakeminer_q7"), gpus=1, info=True):
    w = {"id": WORKER_ID, "name": "rig-FAKE-NAME",
         "stats": {"online": online, "power_draw": 402, "problems": list(problems), "miner_start_time": 1797600000},
         "miners_summary": {"hashrates": [{"miner": "FAKEMINER-Q7", "ver": "9.9", "algo": "FAKEALGO-Z9", "coin": "FAKECOIN",
                                           "hash": hash_khs, "dalgo": "FAKEDALGO", "dcoin": "FAKEDCOIN", "dhash": 5,
                                           "shares": {"accepted": 100, "rejected": 1}}]},
         "overclock": {"algo": "FAKEALGO-Z9", "nvidia": {"power_limit": limit}},
         "flight_sheet": {"name": "FS-NAME-X", "items": [{"coin": "FAKECOIN", "pool": "pool.example",
                                                          "wal_id": 5, "miner": "FAKEMINER-Q7"}]},
         "wallet": "ATK-WALLET-7F3A",
         "gpu_stats": [{"bus_number": i + 1, "temp": 61 + i, "power": 300} for i in range(gpus)]}
    if info:
        w["gpu_info"] = ([{"bus_id": "00:02.0", "brand": "internal", "model": "FAKE-GPU-MODEL"}]
                         + [{"index": i, "brand": "nvidia", "model": "FAKE-GPU-MODEL"} for i in range(gpus)])
    return w


class FakeHive(BaseHTTPRequestHandler):
    def answer(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)

    def handle_any(self, method):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        HIVE["calls"].append((method, self.path, json.loads(raw) if raw else None, self.headers.get("Authorization")))
        if self.path in HIVE["fail"]:
            return self.answer(HIVE["fail"][self.path], {"message": "fake failure"})
        if method == "GET" and self.path == f"/api/v2/farms/{FARM}/workers/{WORKER_ID}":
            return self.answer(200, HIVE["worker"])
        if method == "POST" and self.path == f"/api/v2/farms/{FARM}/workers/overclock":
            return self.answer(200, {"id": 1, "commands": [{"worker_id": WORKER_ID}]})
        if method == "POST" and self.path == f"/api/v2/farms/{FARM}/workers/{WORKER_ID}/command":
            return self.answer(201, {"id": 2, "commands": [{"worker_id": WORKER_ID}]})
        self.answer(404, {"message": "no such fake route"})

    def do_GET(self): self.handle_any("GET")
    def do_POST(self): self.handle_any("POST")
    def log_message(self, *a): pass


def serve(handler):
    port = unitlib.free_port()
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


HIVE_SRV, HIVE_PORT = serve(FakeHive)
HIVE_URL = f"http://127.0.0.1:{HIVE_PORT}/api/v2"

# ------------------------------------------------------------------ the bridge
CLOCK = [600]                                    # minutes since local midnight: 10:00


def load(live=True, **env):
    for k in list(os.environ):
        if k.startswith(("HIVE_", "RIG_")) or k in ("HOUSE_MOCK", "PEAK_GUARD"):
            del os.environ[k]
    st = unitlib.temp_dir("t_rig")
    os.environ.update(HOUSE_STATE=st, HOUSE_SIEM_LOG=st + "/house.jsonl")
    if live:
        os.environ.update(HOUSE_MOCK="0", HIVE_TOKEN=TOKEN, HIVE_FARM_ID=str(FARM), HIVE_WORKER_ID=str(WORKER_ID),
                          HIVE_API=HIVE_URL)
    os.environ.update(env)                       # the case under test wins
    m = load_module("hb", BIN + "/house-bridge.py")
    assert m.STATE == st and m.SIEM_LOG.startswith(st), "refusing: the bridge is not using the temp state"
    m.local_minute = lambda: CLOCK[0]
    HIVE["calls"].clear(); HIVE["fail"].clear()
    return m


def req(m, method, target, body=b""):
    code, text = unitlib.http(m.H, method, target, body)
    try:
        return code, json.loads(text), text
    except ValueError:
        return code, None, text


def hive_writes():
    return [c for c in HIVE["calls"] if c[0] == "POST"]


def siem(m):
    try:
        return [json.loads(line) for line in open(m.SIEM_LOG)]
    except FileNotFoundError:
        return []


def clean_of_names(text):
    low = text.lower()
    return not any(n.lower() in low for n in NAMES) and not any(w in low for w in WORDS)


STATS_KEYS = {"backend", "mock", "online", "state", "hashrate", "gpu_temps_c", "power_w", "power_limit_w", "problems", "writes"}
ALL_EVENTS = []                                  # every rig SIEM line the bridge wrote in this run

# 1. hashrate: kH/s scaled to a number and a unit, nothing else
m = load(live=False)
table = [(0, None), (950, "950.0 kH/s"), (123419000, "123.4 GH/s"), (95200, "95.2 MH/s"), (999.96, "1.0 MH/s"),
         (5e9, "5.0 TH/s"), (5e12, "5000.0 TH/s"), (None, None), ("95200", None), (True, None), (-5, None),
         (float("nan"), None), (float("inf"), None)]
bad = [(v, m.hashrate_text(v), want) for v, want in table if m.hashrate_text(v) != want]
check("hashrate scaling table (0, 950 kH/s, 123419000 kH/s -> 123.4 GH/s, missing/junk -> null)", not bad, str(bad))

# 2. live stats: the contract's fields only, no names even when HiveOS sends them
m = load(RIG_WRITES="1")
check("HIVE_API (loopback) points the bridge at the fake HiveOS", m.HIVE == HIVE_URL and m.RIG_LIVE and m.RIG_WRITES)
HIVE["worker"] = worker()
code, s, text = req(m, "GET", "/rig/stats")
check("GET /rig/stats -> 200 with exactly the contract's keys", code == 200 and set(s) == STATS_KEYS, text)
check("live stats values", s["backend"] == "hiveos" and s["mock"] is False and s["online"] is True and s["state"] == "full"
      and s["hashrate"] == "123.4 GH/s" and s["gpu_temps_c"] == [61] and s["power_w"] == 402 and s["power_limit_w"] == 360
      and s["writes"] is True, text)
check("problems are HiveOS problem tokens only (an unknown one shows as 'other')",
      s["problems"] == ["overheat", "other"] and all(re.fullmatch(r"[a-z0-9_]+", p) for p in s["problems"]), text)
check("no miner, algorithm, coin, pool, payout or flight-sheet name or field in /rig/stats", clean_of_names(text), text)
g = HIVE["calls"][0]
check("stats read: GET the worker with the bearer token", g[0] == "GET" and g[1] == f"/api/v2/farms/{FARM}/workers/{WORKER_ID}"
      and g[3] == "Bearer " + TOKEN, str(g))
n = len(HIVE["calls"]); req(m, "GET", "/rig/stats")
check("stats are cached (30 s)", len(HIVE["calls"]) == n)


def state_of(**kw):
    HIVE["worker"] = worker(**kw); m.forget("rig")
    return req(m, "GET", "/rig/stats")[1]


states = [(dict(limit="200"), "eco"), (dict(limit="210"), "eco"), (dict(limit="211"), "on"), (dict(limit="280"), "on"),
          (dict(limit="349"), "on"), (dict(limit="350"), "full"), (dict(limit=360), "full"), (dict(limit="360 360", gpus=2), "full"),
          (dict(limit="200 200", gpus=2), "eco"), (dict(limit="0"), "on"), (dict(limit=""), "on"),
          (dict(hash_khs=0), "off"), (dict(online=False), "off"), (dict(problems=["no_hashrate"]), "off")]
got = [(kw, state_of(**kw)["state"], want) for kw, want in states]
check("state: off when not mining, eco <= RIG_ECO_W+10, full >= RIG_FULL_W-10, else on",
      all(a == b for _, a, b in got), str([x for x in got if x[1] != x[2]]))
s = state_of(limit="0")
check("power limit 0 (stock) or unset -> power_limit_w null", s["power_limit_w"] is None)
HIVE["worker"] = {}; m.forget("rig")
code, s, text = req(m, "GET", "/rig/stats")
check("missing fields: offline, off, nulls and empty lists", code == 200 and s == {
    "backend": "hiveos", "mock": False, "online": False, "state": "off", "hashrate": None, "gpu_temps_c": [],
    "power_w": None, "power_limit_w": None, "problems": [], "writes": True}, text)
HIVE["worker"] = {"stats": "x", "miners_summary": {"hashrates": [{"hash": "lots"}, 5]}, "gpu_stats": [{"temp": "hot"}, 3],
                  "overclock": {"nvidia": {"power_limit": "a lot"}}}; m.forget("rig")
code, s, text = req(m, "GET", "/rig/stats")
check("junk field types are dropped, not passed on", code == 200 and s["hashrate"] is None and s["gpu_temps_c"] == []
      and s["power_limit_w"] is None and s["state"] == "off", text)
HIVE["worker"] = worker(problems=[{"code": "overheat"}, ["x"], "overheat"]); m.forget("rig")
code, s, text = req(m, "GET", "/rig/stats")
check("a dict or list in stats.problems is 'other', not a 502", code == 200 and s["problems"] == ["other", "overheat"], text)
HIVE["worker"] = worker(online=False, hash_khs=95200); m.forget("rig")
code, s, text = req(m, "GET", "/rig/stats")
check("offline worker with HiveOS's last numbers: no hashrate, temperatures or watts shown",
      code == 200 and s["online"] is False and s["state"] == "off" and s["hashrate"] is None and s["gpu_temps_c"] == []
      and s["power_w"] is None, text)
HIVE["worker"] = worker(problems=["no_hashrate"], hash_khs=95200); m.forget("rig")
code, s, text = req(m, "GET", "/rig/stats")
check("online but not mining: no hashrate, but its temperature and watts stay (they are real)",
      code == 200 and s["state"] == "off" and s["hashrate"] is None and s["gpu_temps_c"] == [61] and s["power_w"] == 402, text)

# 3. writes on: exactly the overclock body, then a start only when the miner is not running
CLOCK[0] = 600
HIVE["worker"] = worker(hash_khs=0, limit="360", gpus=1); HIVE["calls"].clear()
code, out, text = req(m, "POST", "/rig/power/eco", b'{"power_limit": 999, "gpu_index": "0,1,2,3", "wallet": "x"}')
w = hive_writes()
check("eco (live, writes on) -> 200 sent, level, power_limit_w, start_sent", code == 200 and out == {
    "ok": True, "sent": True, "level": "eco", "power_limit_w": 200, "start_sent": True, "mock": False}, text)
check("eco sends exactly the overclock body (200 W, gpu_index \"0\"; the request body is ignored)",
      len(w) == 2 and w[0][1] == f"/api/v2/farms/{FARM}/workers/overclock" and w[0][2] == {
          "gpu_data": [{"gpus": [{"worker_id": WORKER_ID, "gpu_index": "0"}], "nvidia": {"power_limit": 200}}]}
      and w[0][3] == "Bearer " + TOKEN, str(w))
check("...then miner start, because it was not running", len(w) == 2 and w[1][1] == f"/api/v2/farms/{FARM}/workers/{WORKER_ID}/command"
      and w[1][2] == {"command": "miner", "data": {"action": "start"}}, str(w))
check("the eco answer carries no names", clean_of_names(text), text)
HIVE["worker"] = worker(hash_khs=95200, limit="200", gpus=2); HIVE["calls"].clear()
code, out, text = req(m, "POST", "/rig/power/full")
w = hive_writes()
check("full on a running 2-GPU rig: overclock 360 W on gpu_index \"0,1\" (not the internal GPU), no start",
      code == 200 and out["level"] == "full" and out["power_limit_w"] == 360 and out["start_sent"] is False
      and len(w) == 1 and w[0][2] == {
          "gpu_data": [{"gpus": [{"worker_id": WORKER_ID, "gpu_index": "0,1"}], "nvidia": {"power_limit": 360}}]}, str(w))
HIVE["worker"] = worker(hash_khs=0, gpus=2, info=False); HIVE["calls"].clear()
req(m, "POST", "/rig/power/full"); w = hive_writes()
check("no gpu_info: one index per gpu_stats entry (\"0,1\")", w and w[0][2]["gpu_data"][0]["gpus"][0]["gpu_index"] == "0,1", str(w))
HIVE["worker"] = {"stats": {"online": True}}; HIVE["calls"].clear()
req(m, "POST", "/rig/power/eco"); w = hive_writes()
check("nothing known about the GPUs: gpu_index \"0\"", w and w[0][2]["gpu_data"][0]["gpus"][0]["gpu_index"] == "0", str(w))
n_ev = len(siem(m))
for lvl in ("eco", "full"):
    for wk in (worker(online=False, hash_khs=0), {}, {"stats": {"online": "yes"}}):
        HIVE["worker"] = wk; HIVE["calls"].clear()
        code, out, text = req(m, "POST", f"/rig/power/{lvl}")
        check(f"{lvl} on a rig HiveOS doesn't report online ({str(wk)[:40]}) -> 409, nothing sent (HiveOS would queue it)",
              code == 409 and out == {"error": "the rig is offline; nothing was sent"} and not hive_writes()
              and [c[0] for c in HIVE["calls"]] == ["GET"], text)
ev = siem(m)[n_ev:]
check("...SIEM lines: code 409, sent false", len(ev) == 6 and all(e["code"] == 409 and e["sent"] is False for e in ev), str(ev))
HIVE["worker"] = worker(hash_khs=0, problems=[{"code": "overheat"}]); HIVE["calls"].clear()
code, out, text = req(m, "POST", "/rig/power/full")
check("odd problems from HiveOS never fail a write half-way: overclock and start both sent",
      code == 200 and len(hive_writes()) == 2, text)
check("every HiveOS write is one of two constant paths", all(c[1] in (f"/api/v2/farms/{FARM}/workers/overclock",
                                                                      f"/api/v2/farms/{FARM}/workers/{WORKER_ID}/command")
                                                         for c in hive_writes()))
ALL_EVENTS += siem(m)

m2 = load(RIG_WRITES="1", RIG_ECO_W="150", RIG_FULL_W="300")
HIVE["worker"] = worker(hash_khs=95200, limit="150")
code, out, _ = req(m2, "POST", "/rig/power/eco"); w = hive_writes()
check("RIG_ECO_W=150 is the eco power limit sent", code == 200 and out["power_limit_w"] == 150
      and w[0][2]["gpu_data"][0]["nvidia"] == {"power_limit": 150}, str(w))
m2.forget("rig")
check("...and the stats thresholds follow it (150 W -> eco)", req(m2, "GET", "/rig/stats")[1]["state"] == "eco")
ALL_EVENTS += siem(m2)

# 4. writes off: eco/full change nothing; stop is always real
m = load()                                       # live, RIG_WRITES unset
HIVE["worker"] = worker(hash_khs=0)
for lvl in ("eco", "full"):
    code, out, text = req(m, "POST", f"/rig/power/{lvl}")
    check(f"{lvl} with rig writes off -> 200 sent false, no HiveOS call at all", code == 200 and out == {
        "ok": True, "sent": False, "reason": "rig writes are off", "mock": False} and not HIVE["calls"], text)
check("stats say writes: false", req(m, "GET", "/rig/stats")[1]["writes"] is False)
HIVE["calls"].clear()
code, out, text = req(m, "POST", "/rig/stop")
w = hive_writes()
check("stop with rig writes off is still real: miner stop sent", code == 200 and out == {"ok": True, "sent": True, "mock": False}
      and len(w) == 1 and w[0][1] == f"/api/v2/farms/{FARM}/workers/{WORKER_ID}/command"
      and w[0][2] == {"command": "miner", "data": {"action": "stop"}}, f"{text} {w}")
ALL_EVENTS += siem(m)

# 5. peak: eco/full refused 16:00-20:59 (injected clock), stop never
m = load(RIG_WRITES="1")
HIVE["worker"] = worker(hash_khs=0)
PEAK_BODY = {"error": "refused: 16:00-21:00 is peak; eco and full are refused in peak (only /rig/stop works then)"}
for minute, label, refused in ((960, "16:00", True), (1259, "20:59", True), (1260, "21:00", False), (959, "15:59", False)):
    CLOCK[0] = minute
    for lvl in ("eco", "full"):
        HIVE["calls"].clear()
        code, out, text = req(m, "POST", f"/rig/power/{lvl}")
        if refused:
            check(f"{lvl} at {label} -> 409 peak, nothing sent", code == 409 and out == PEAK_BODY and not HIVE["calls"], text)
        else:
            check(f"{lvl} at {label} -> 200 and sent", code == 200 and out["sent"] is True and hive_writes(), text)
CLOCK[0] = 1020                                  # 17:00
HIVE["calls"].clear()
code, out, _ = req(m, "POST", "/rig/stop")
check("stop at 17:00 (peak) -> 200 and sent", code == 200 and out["sent"] is True and len(hive_writes()) == 1)
ALL_EVENTS += siem(m)
m = load(RIG_WRITES="1", PEAK_GUARD="off")
HIVE["worker"] = worker(hash_khs=0)
code, out, _ = req(m, "POST", "/rig/power/full")
check("PEAK_GUARD=off: full at 17:00 -> 200 and sent", code == 200 and out["sent"] is True)
m = load(RIG_WRITES="1", PEAK_GUARD="17:30-19:00")
code, out, _ = req(m, "POST", "/rig/power/eco")
check("PEAK_GUARD=17:30-19:00: eco at 17:00 allowed", code == 200)
CLOCK[0] = 1050
code, out, _ = req(m, "POST", "/rig/power/eco")
check("...and at 17:30 refused with that window in the message", code == 409 and "17:30-19:00 is peak" in out["error"])
CLOCK[0] = 600

# 6. 404 table: exact spelling only, nothing sent, no SIEM line
m = load(RIG_WRITES="1")
HIVE["worker"] = worker()
before = len(siem(m))
bad_posts = ["/rig/start", "/rig/wallet/x", "/rig/wallet/ATK-WALLET-7F3A", "/rig/power/max", "/rig/power/eco/", "/rig/power/ECO",
             "//rig/power/eco", "/rig/power/eco?x=1", "/rig/power", "/rig/power/", "/rig", "/rig/", "/rig/stop/", "//rig/stop",
             "/rig/stop?now=1", "/rig/stats", "/rig/power/eco%2F", "/rig/power/full#x", "/rig/pool/x", "/rig/config",
             "/rig/power/eco/../full"]
fails = [(t, c) for t in bad_posts for c in [req(m, "POST", t)[0]] if c != 404]
check(f"POST 404 for {len(bad_posts)} other /rig paths (/rig/start, wallet, max, '/', case, '//', query)", not fails, str(fails))
bad_gets = ["/rig/power/eco", "/rig/stop", "//rig/stats", "/rig/stats?x=1", "/rig/stats/", "/rig/start"]
fails = [(t, c) for t in bad_gets for c in [req(m, "GET", t)[0]] if c != 404]
check("GET 404 for every /rig path but /rig/stats (and '//rig/stats')", not fails, str(fails))
check("...the 404s sent nothing to HiveOS and wrote no SIEM line", not hive_writes() and len(siem(m)) == before)
check("the bridge has no /rig/start route left", "/rig/start" not in m.POSTS and "/rig/start" not in m.RIG_POSTS
      and set(m.RIG_POSTS) == {"/rig/stop", "/rig/power/eco", "/rig/power/full"} and not any(p.startswith("/rig") for p in m.POSTS))
code, out, _ = req(m, "POST", "/rig/power/eco", b"not json")
check("a body that is not JSON -> 400, nothing sent", code == 400 and not hive_writes())

# 7. RIG_ECO_W / RIG_FULL_W validated at startup: a bad value turns rig writes off
bad_watts = [("abc", "360"), ("200", "400"), ("99", "360"), ("300", "200"), ("200", "200"), ("-1", "360"), ("200.5", "360"),
             ("\uff12\uff10\uff10", "360"), ("200", "1e3"), ("0200x", "360")]
for eco, full in bad_watts:
    m = load(RIG_WRITES="1", RIG_ECO_W=eco, RIG_FULL_W=full)
    HIVE["worker"] = worker(hash_khs=0)
    code, out, _ = req(m, "POST", "/rig/power/eco")
    ok_ = (not m.RIG_WRITES and m.RIG_W_PROBLEM and (m.RIG_ECO_W, m.RIG_FULL_W) == (200, 360) and code == 200
           and out.get("reason") == "rig writes are off" and not HIVE["calls"])
    check(f"RIG_ECO_W={eco!r} RIG_FULL_W={full!r} -> rig writes off ({m.RIG_W_PROBLEM})", ok_, str(out))
m = load(RIG_WRITES="1", RIG_ECO_W="", RIG_FULL_W=" 340 ")
check("empty RIG_ECO_W means the default; spaces are trimmed", m.RIG_WRITES and (m.RIG_ECO_W, m.RIG_FULL_W) == (200, 340))
m = load(RIG_WRITES="yes")
check("RIG_WRITES other than 1 -> writes off", not m.RIG_WRITES)
for api in ("http://hive.example/api/v2", "https://127.0.0.1:18001/api/v2", "http://127.0.0.1:18001@evil.example/api/v2",
            "http://127.0.0.1.evil.example:18001/api"):
    m = load(HIVE_API=api)
    check(f"HIVE_API {api} ignored (loopback http only)", m.HIVE == m.HIVE_DEFAULT)

# 8. mock rig levels
m = load(live=False)
HIVE["calls"].clear()
s = req(m, "GET", "/rig/stats")[1]
check("mock stats: backend mock, mock true, writes false, the contract's keys", set(s) == STATS_KEYS and s["backend"] == "mock"
      and s["mock"] is True and s["writes"] is False and s["state"] == "full", str(s))
code, out, _ = req(m, "POST", "/rig/power/eco"); s = req(m, "GET", "/rig/stats")[1]
check("mock eco -> 200 mock, state eco, ~210 W, hashrate scaled", code == 200 and out == {
    "ok": True, "sent": False, "level": "eco", "power_limit_w": 200, "mock": True} and s["state"] == "eco"
      and s["power_w"] == 210 and s["power_limit_w"] == 200 and s["hashrate"] == "78.4 MH/s", f"{out} {s}")
code, out, _ = req(m, "POST", "/rig/power/full"); s = req(m, "GET", "/rig/stats")[1]
check("mock full -> state full, ~360 W", code == 200 and out["mock"] is True and s["state"] == "full" and s["power_w"] == 360
      and s["hashrate"] == "94.1 MH/s", str(s))
code, out, _ = req(m, "POST", "/rig/stop"); s = req(m, "GET", "/rig/stats")[1]
check("mock stop -> state off, ~95 W, no hashrate", code == 200 and out == {"ok": True, "sent": False, "state": "off", "mock": True}
      and s["state"] == "off" and s["power_w"] == 95 and s["hashrate"] is None, f"{out} {s}")
CLOCK[0] = 1000
code, out, _ = req(m, "POST", "/rig/power/full")
check("mock full at 16:40 -> 409 peak too (the mock behaves like the rig)", code == 409 and out == PEAK_BODY)
CLOCK[0] = 600
check("the mock never calls HiveOS", not HIVE["calls"])
ev = siem(m)
check("mock: one SIEM line per command, mock true, sent false", [e["action"] for e in ev] == ["eco", "full", "stop", "full"]
      and all(e["mock"] is True and e["sent"] is False for e in ev) and [e["code"] for e in ev] == [200, 200, 200, 409], str(ev))
ALL_EVENTS += ev

# 9. SIEM lines: one per rig command, the mail bridge's form; failures too
m = load(RIG_WRITES="1")
HIVE["worker"] = worker(hash_khs=0)
t0 = int(time.time() * 1000)
req(m, "POST", "/rig/power/full"); req(m, "POST", "/rig/stop"); req(m, "GET", "/rig/stats")
ev = siem(m)
check("two commands -> two SIEM lines (a stats read writes none)", len(ev) == 2, str(ev))
e = ev[0] if ev else {}
check("SIEM line fields", set(e) == {"source", "time", "house", "event", "action", "sent", "mock", "code"}
      and e["source"] == "house-bridge" and e["house"] == "rig" and e["event"] == "rig_command" and e["action"] == "full"
      and e["sent"] is True and e["mock"] is False and e["code"] == 200 and isinstance(e["time"], int) and e["time"] >= t0, str(e))
HIVE["fail"][f"/api/v2/farms/{FARM}/workers/overclock"] = 500
code, out, text = req(m, "POST", "/rig/power/eco")
check("HiveOS failing the overclock -> 502 without the token", code == 502 and TOKEN not in text and "HiveOS HTTP 500" in text, text)
e = siem(m)[-1]
check("...SIEM line: code 502, sent true (the write went out)", e["code"] == 502 and e["sent"] is True and e["action"] == "eco", str(e))
HIVE["fail"][f"/api/v2/farms/{FARM}/workers/{WORKER_ID}"] = 503
req(m, "POST", "/rig/power/full")
e = siem(m)[-1]
check("HiveOS failing the worker read -> SIEM code 502, sent false (no write went out)", e["code"] == 502 and e["sent"] is False, str(e))
HIVE["fail"].clear()
# The limit goes out, then the start fails: say what changed, and read HiveOS afresh after.
HIVE["worker"] = worker(hash_khs=0, limit="360"); m.forget("rig")
before = req(m, "GET", "/rig/stats")[1]       # now cached: 360 W
HIVE["worker"] = worker(hash_khs=0, limit="200")
HIVE["fail"][f"/api/v2/farms/{FARM}/workers/{WORKER_ID}/command"] = 500
code, out, text = req(m, "POST", "/rig/power/eco")
check("the overclock goes out but the miner start fails -> 502 that says the power limit was sent",
      code == 502 and out == {"error": "power limit 200 W sent, but the miner start failed: HiveOS HTTP 500"}
      and TOKEN not in text, text)
after = req(m, "GET", "/rig/stats")[1]
check("...and /rig/stats reads HiveOS again instead of the cached 360 W", before["power_limit_w"] == 360
      and after["power_limit_w"] == 200, f"{before} {after}")
HIVE["worker"] = worker(hash_khs=95200, limit="200"); m.forget("rig")
before = req(m, "GET", "/rig/stats")[1]       # cached: mining
HIVE["worker"] = worker(hash_khs=0, limit="200")
code, out, text = req(m, "POST", "/rig/stop")
after = req(m, "GET", "/rig/stats")[1]
check("a stop whose HiveOS call fails -> 502, and the stats cache is dropped too", code == 502
      and before["state"] == "eco" and after["state"] == "off", f"{code} {before['state']} {after['state']}")
HIVE["fail"].clear()
open(m.STATE + "/testing", "w").close()
req(m, "POST", "/rig/stop")
e = siem(m)[-1]
check("a rig command during a test run carries house_test", e.get("house_test") is True and e["action"] == "stop", str(e))
ALL_EVENTS += siem(m)
os.remove(m.STATE + "/testing")
os.environ["HOUSE_SIEM_LOG"] = "/nonexistent-dir-t-rig/house.jsonl"
m = load_module("hb", BIN + "/house-bridge.py"); m.local_minute = lambda: CLOCK[0]
code, _, _ = req(m, "POST", "/rig/stop")
check("an unwritable SIEM log never fails the command", code == 200)


# 10. the Falcon rules: no rig event can satisfy a lock rule; the timeline shows them
def cql(path):
    """The stages of a rule (comment lines dropped), split on '|'."""
    text = "\n".join(l for l in open(path).read().splitlines() if not l.strip().startswith("//"))
    return [s.strip() for s in text.split("|") if s.strip()]


COMPARE = re.compile(r'(#?[A-Za-z_@][\w.@\[\]]*)\s*(!=|=)\s*("([^"]*)"|\*|[0-9]+)')
AGGREGATE = re.compile(r"(count|table|groupBy|select|sort|head|tail)\(.*", re.S)


def field_values(ev):
    """An event as Falcon sees it after parser.yaml: flat dotted fields as strings, plus the tags."""
    out = {}

    def walk(prefix, v):
        if isinstance(v, dict):
            for k, x in v.items():
                walk(f"{prefix}.{k}" if prefix else k, x)
        else:
            out[prefix] = "true" if v is True else "false" if v is False else str(v)
    walk("", ev)
    out.update({"#event.module": "openshell", "event.module": "openshell", "event.kind": "event", "Vendor": "nvidia",
                "observer.type": "proxy", "event.dataset": f"house.{ev.get('source', '')}"})
    return out


def compare(stage, f):
    m_ = COMPARE.fullmatch(stage)
    if not m_:
        raise ValueError(f"unsupported CQL filter: {stage}")
    name, op, rhs, quoted = m_.groups()
    have = f.get(name)
    if op == "!=":
        return have is None or have != (quoted if quoted is not None else rhs)
    if rhs == "*":
        return have is not None
    want = quoted if quoted is not None else rhs
    return have is not None and (fnmatch.fnmatchcase(have, want) if "*" in want else have == want)


def passes(stages, ev):
    """True if ev gets through every filter stage before the first aggregate. Unknown syntax raises,
    so a changed rule makes this suite fail rather than pass by accident."""
    f = field_values(ev)
    for stage in stages:
        if AGGREGATE.fullmatch(stage) or re.fullmatch(r"\w+\s*(>=|<=|>|<)\s*[0-9]+", stage):
            return True
        if not any(compare(part.strip(), f) for part in re.split(r"\s+or\s+", stage)):
            return False
    return True


CORR, MALW, TL = (os.path.join(REPO, "falcon", n) for n in ("correlation-rule.cql", "malware-verdict-rule.cql", "timeline.cql"))
samples = [json.loads(line) for line in open(os.path.join(REPO, "falcon", "sample-events.jsonl"))]
denial = next(e for e in samples if e.get("action") == "Denied" and e.get("dst_endpoint", {}).get("port") == 8787)
verdict = next(e for e in samples if e.get("house") == "malware_verdict")
untagged = lambda e: {k: v for k, v in e.items() if k != "house_test"}
try:
    corr, malw, tl = cql(CORR), cql(MALW), cql(TL)
    check("control: an untagged 8787 denial passes the blocks rule's filters", passes(corr, untagged(denial)))
    check("control: a tagged (house_test) denial does not", not passes(corr, {**denial, "house_test": True}))
    check("control: an untagged malicious verdict passes the malware rule", passes(malw, untagged(verdict)))
    synthetic = [{"source": "house-bridge", "time": 1797600000000, "house": "rig", "event": "rig_command", "action": a,
                  "sent": s_, "mock": mk, "code": c} for a in ("stop", "eco", "full") for s_ in (True, False)
                 for mk in (True, False) for c in (200, 400, 409, 502)]
    rig_events = [e for e in ALL_EVENTS if e.get("house") == "rig"] + synthetic
    check(f"the bridge wrote rig events in this run ({len([e for e in ALL_EVENTS if e.get('house') == 'rig'])})",
          len(rig_events) >= len(synthetic) + 10)
    hits = [e for e in rig_events if passes(corr, untagged(e))]
    check(f"no rig event ({len(rig_events)}, untagged) gets through correlation-rule.cql: count 0, so blocks >= 2 never fires",
          not hits, str(hits[:2]))
    hits = [e for e in rig_events if passes(malw, untagged(e))]
    check("no rig event gets through malware-verdict-rule.cql", not hits, str(hits[:2]))
    check("every rig event shows on timeline.cql", all(passes(tl, e) for e in rig_events))
    cols = re.search(r"table\(\[(.*?)\]", open(TL).read(), re.S).group(1)
    cols = {c.strip() for c in cols.split(",")}
    check("the timeline table has the rig fields (house, event, action, sent, code, mock)",
          {"house", "event", "action", "sent", "code", "mock"} <= cols, str(cols))
except ValueError as e:
    check("the Falcon rules parse", False, str(e))

# 11. the startup log line, and bad watts logged at startup
HIVE["calls"].clear()
port = unitlib.free_port()
st = unitlib.temp_dir("t_rig_start")
env = {k: v for k, v in os.environ.items() if not k.startswith(("HIVE_", "RIG_"))}
env.update(HOUSE_STATE=st, HOUSE_SIEM_LOG=st + "/house.jsonl", HOUSE_PORT=str(port), HOUSE_MOCK="0", HIVE_TOKEN=TOKEN,
           HIVE_FARM_ID=str(FARM), HIVE_WORKER_ID=str(WORKER_ID), HIVE_API=HIVE_URL, RIG_WRITES="1", RIG_ECO_W="99")


def startup_lines(env):
    """The bridge's first log lines: read until its HIVE_API line (the last startup line here)."""
    p = subprocess.Popen([sys.executable, "-u", BIN + "/house-bridge.py"], env=env, cwd=st, stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lines, done = [], threading.Event()

    def read():
        for line in p.stdout:
            lines.append(line.strip())
            if "HIVE_API" in line:
                break
        done.set()
    threading.Thread(target=read, daemon=True).start()
    done.wait(15)
    p.kill(); p.wait(5)
    return "\n".join(lines)


out = startup_lines(env)
check("startup with RIG_ECO_W=99: 'rig writes are OFF' logged, no rig-write in the live list",
      f"house-bridge on :{port}, mock=False" in out and "rig writes are OFF" in out and "rig-write" not in out
      and TOKEN not in out, out)
env.update(RIG_ECO_W="200", HOUSE_PORT=str(unitlib.free_port(avoid=(port,))))
out = startup_lines(env)
check("startup with writes on: live has rig,rig-write and the peak guard and watts are shown",
      "rig,rig-write" in out and "peak_guard=16:00-21:00" in out and "rig_eco_w=200 rig_full_w=360" in out
      and "rig writes are OFF" not in out and "rig ids invalid" not in out and "PEAK_GUARD invalid" not in out
      and TOKEN not in out, out)
bad_env = dict(env, HIVE_FARM_ID="12a", PEAK_GUARD="16-21", HOUSE_PORT=str(unitlib.free_port(avoid=(port,))))
out = startup_lines(bad_env)
check("startup with HIVE_FARM_ID=12a and PEAK_GUARD=16-21: both logged at startup, the values and token not printed",
      "rig ids invalid" in out and "PEAK_GUARD invalid" in out and "12a" not in out and TOKEN not in out, out)
ids = [(v, load(HIVE_WORKER_ID=v).RIG_IDS_OK) for v in ("7", " 7 ", "1234567890", "+7", "7_0", "\u0667", "12a", "1e3")]
check("rig ids: whole ASCII numbers only", [ok_ for _, ok_ in ids] == [True, True, True, False, False, False, False, False], str(ids))
peaks = [(v, load(PEAK_GUARD=v).PEAK_OK) for v in ("off", "16:00-21:00", "17:30-19:00", "OFF", "16-21", "", "24:00-01:00", "16:00")]
check("PEAK_GUARD: off or HH:MM-HH:MM", [ok_ for _, ok_ in peaks] == [True, True, True, False, False, False, False, False], str(peaks))
check("startup made no HiveOS call", not HIVE["calls"], str(HIVE["calls"]))

# 12. house-mode: after a confirmed lockdown, the rig is stopped host-side in the background
os.environ.update(MODE_KEY="m" * 32, LOCK_KEY="l" * 32, TELEGRAM_BOT_TOKEN="PASTE")
for k in ("RIG_STOP_ON_LOCK", "HOUSE_BRIDGE_PORT"):
    os.environ.pop(k, None)
hm = load_module("hm", BIN + "/house-mode.py")
assert hm.STATE_DIR == os.environ["HOUSE_STATE"], "refusing: house-mode is not using the temp state"
hm.is_night = lambda now=None: False
hm.time = types.SimpleNamespace(**{k: getattr(time, k) for k in ("time", "strftime")}, sleep=lambda s: None)
ALERTS, LOGS = [], []
hm.notify = ALERTS.append
real_log = hm.log
hm.log = lambda *a: (LOGS.append(" ".join(str(x) for x in a)), real_log(*a))
LOADED, FAIL = set(), {"add": None, "add_loads": None}


def fake_policy(*args):
    ok_ = types.SimpleNamespace(returncode=0, stdout="", stderr="")
    if args[0] == "list":
        return types.SimpleNamespace(returncode=0, stdout="\n".join(f"    \u25cf {n} [user-added] - x" for n in sorted(LOADED)), stderr="")
    if args[0] == "remove":
        LOADED.discard(args[1]); return ok_
    if args[0] == "add":
        name = re.search(r"name: (\S+)", open(args[2]).read()).group(1)
        if FAIL["add"] == name:
            return types.SimpleNamespace(returncode=1, stdout="", stderr="add rejected")
        LOADED.add(name)
        if FAIL["add_loads"] == name:           # loaded, but the call reports a failure (a timeout, say)
            return types.SimpleNamespace(returncode=1, stdout="", stderr="timed out")
        return ok_
    raise AssertionError(f"unexpected policy call {args}")


hm.policy = fake_policy
THREADS = []
orig_stop = hm.stop_rig_after_lock
hm.stop_rig_after_lock = lambda: THREADS.append(orig_stop()) or THREADS[-1]
BRIDGE = {"mode": "ok", "hits": [], "release": threading.Event()}


class FakeBridge(BaseHTTPRequestHandler):
    def do_POST(self):
        BRIDGE["hits"].append((self.path, self.headers.get("Content-Length")))
        if BRIDGE["mode"] == "slow":
            BRIDGE["release"].wait(5)
        code = 502 if BRIDGE["mode"] == "fail" else 200
        data = json.dumps({"ok": code == 200, "sent": True, "mock": False} if code == 200 else {"error": "HiveOS HTTP 500"}).encode()
        try:
            self.send_response(code); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
        except OSError:
            pass

    def log_message(self, *a): pass


BR_SRV, BR_PORT = serve(FakeBridge)
os.environ["HOUSE_BRIDGE_PORT"] = str(BR_PORT)


def lock_once(mode="ok"):
    BRIDGE.update(mode=mode, hits=[]); BRIDGE["release"].clear(); THREADS.clear(); LOGS.clear()
    hm.save_state({"mode": "home", "locked": False}); LOADED.clear(); LOADED.add("house-home")
    t0 = time.time()
    code, s = hm.lockdown({"reason": "t", "replay": False, "by": "test"})
    return code, s, time.time() - t0


check("default rig stop timeout is 45 s (the bridge's HiveOS call can take over 20 s)", hm.RIG_STOP_TIMEOUT == 45)
code, s, took = lock_once("ok")
t = THREADS[0] if THREADS else None
check("lockdown -> 200 Vacation + locked, and a rig-stop thread started", code == 200 and s["mode"] == "vacation" and s["locked"]
      and isinstance(t, threading.Thread) and t.daemon, f"{code} {s} {THREADS}")
t and t.join(10)
check("...it POSTed /rig/stop to 127.0.0.1:HOUSE_BRIDGE_PORT with an empty body", BRIDGE["hits"] == [("/rig/stop", "0")], str(BRIDGE["hits"]))
check("...and logged the answer", any("rig stop -> 200" in line for line in LOGS), str(LOGS))

code, s, took = lock_once("slow")
check("a slow bridge never delays the lockdown (returned before the stop answered)", code == 200 and took < 2
      and THREADS and THREADS[0].is_alive(), f"{code} took {took:.2f}s")
BRIDGE["release"].set(); THREADS and THREADS[0].join(10)
hm.RIG_STOP_TIMEOUT = 0.5
code, s, took = lock_once("slow")
THREADS and THREADS[0].join(10)
BRIDGE["release"].set()
check("the stop gives up after RIG_STOP_TIMEOUT; the lockdown still stands", code == 200 and took < 2
      and hm.load_state()["locked"] is True and hm.load_state()["mode"] == "vacation", str(LOGS))
check("...the timeout is logged as a failure", any("rig stop failed" in line and "Timeout" in line for line in LOGS), str(LOGS))
hm.RIG_STOP_TIMEOUT = 45

code, s, _ = lock_once("fail")
THREADS and THREADS[0].join(10)
check("bridge answers 502: logged, lockdown 200 and locked", code == 200 and s["locked"]
      and any("rig stop failed: HTTP 502" in line for line in LOGS), str(LOGS))
BR_SRV.shutdown(); BR_SRV.server_close()
code, s, _ = lock_once("ok")
THREADS and THREADS[0].join(10)
check("bridge down: logged, lockdown 200 and locked", code == 200 and s["locked"]
      and any("rig stop failed" in line for line in LOGS), str(LOGS))
BR_SRV, BR_PORT = serve(FakeBridge)
os.environ["HOUSE_BRIDGE_PORT"] = str(BR_PORT)

os.environ["RIG_STOP_ON_LOCK"] = "0"
code, s, _ = lock_once("ok")
time.sleep(0.3)
check("RIG_STOP_ON_LOCK=0: lockdown 200, no thread, no request, says skipped", code == 200 and THREADS == [None]
      and not BRIDGE["hits"] and any("rig stop skipped" in line for line in LOGS), f"{THREADS} {BRIDGE['hits']}")
os.environ.pop("RIG_STOP_ON_LOCK")
os.environ["HOUSE_BRIDGE_PORT"] = "87x"
code, s, _ = lock_once("ok")
check("a HOUSE_BRIDGE_PORT that is not a number: skipped, lockdown 200", code == 200 and THREADS == [None] and not BRIDGE["hits"])
os.environ["HOUSE_BRIDGE_PORT"] = str(BR_PORT)

real_thread = hm.threading.Thread


class NoThread(real_thread):
    def start(self):
        raise RuntimeError("can't start new thread")


hm.threading = types.SimpleNamespace(Thread=NoThread, Lock=threading.Lock, RLock=threading.RLock)
code, s, _ = lock_once("ok")
hm.threading = threading
check("a rig-stop thread that cannot start never fails the lockdown", code == 200 and s["locked"] and THREADS == [None]
      and any("rig stop not started" in line for line in LOGS), str(LOGS))

FAIL["add"] = "house-vacation"
code, s, _ = lock_once("ok")
check("a lockdown whose switch fails stops nothing yet", code == 500 and THREADS == [] and not BRIDGE["hits"], f"{code} {THREADS}")
FAIL["add"] = None
hm.maintenance_once()
THREADS and THREADS[0] and THREADS[0].join(10)
check("...the maintenance retry that confirms Vacation stops the rig", hm.load_state()["mode"] == "vacation"
      and BRIDGE["hits"] == [("/rig/stop", "0")], str(BRIDGE["hits"]))

FAIL["add_loads"] = "house-vacation"
code, s, _ = lock_once("ok")
FAIL["add_loads"] = None
THREADS and THREADS[0] and THREADS[0].join(10)
check("Vacation loaded but the switch reported a failure: lockdown 500, state vacation + locked, the rig stopped",
      code == 500 and hm.load_state()["mode"] == "vacation" and hm.load_state()["locked"] is True
      and BRIDGE["hits"] == [("/rig/stop", "0")], f"{code} {hm.load_state()} {BRIDGE['hits']}")
for _ in range(3):
    hm.maintenance_once()
time.sleep(0.2)
check("...once: the maintenance passes find Vacation and send no second stop", BRIDGE["hits"] == [("/rig/stop", "0")],
      str(BRIDGE["hits"]))

# the whole path: house-mode -> this bridge (mock rig) -> rig off + a SIEM line
m = load(live=False)
BR_SRV.shutdown(); BR_SRV.server_close()
BR_SRV, BR_PORT = serve(m.H)
os.environ["HOUSE_BRIDGE_PORT"] = str(BR_PORT)
code, s, _ = lock_once("ok")
THREADS and THREADS[0] and THREADS[0].join(10)
ev = siem(m)
check("lockdown against the real bridge (mock rig): rig state off, one rig stop SIEM line",
      code == 200 and m.rig_stats()["state"] == "off" and [(e["action"], e["code"]) for e in ev] == [("stop", 200)]
      and any("rig stop -> 200" in line for line in LOGS), f"{ev} {LOGS}")
BR_SRV.shutdown(); BR_SRV.server_close()
HIVE_SRV.shutdown(); HIVE_SRV.server_close()

print(f"{sum(R)}/{len(R)} checks passed")
sys.exit(0 if all(R) else 1)
