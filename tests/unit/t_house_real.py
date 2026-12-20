"""Fake-upstream test of house-bridge.py real mode: FoxESS signing/throttle/normalising, writes
gated by FOXESS_WRITES, peak guard, window-2 preserved, HiveOS, TRMNL, news, no secrets in errors.
usage: python3 tests/unit/t_house_real.py [bin dir]       (default: the repo's bin/)

urlopen is replaced by fake FoxESS / HiveOS / TRMNL / news upstreams (the network guard in unitlib
refuses anything else), state is a temp dir, and the one HTTP check goes through the handler over
a socketpair (no listening port). Battery writes use the values-in-path API through
battery_write(path). The 15-minute gap and the trip watch have their own suite (t_fox_guard),
so here FOX_WRITE_GAP=0 and the watch is off."""
import hashlib, importlib.util, io, json, os, sys, time, urllib.error
sys.dont_write_bytecode = True                 # no __pycache__ in tests/unit or bin/
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unitlib

BIN = unitlib.setup("t_house_real")
BRIDGE = BIN + "/house-bridge.py"


def load(**env):
    for k in ("HOUSE_MOCK", "FOXESS_TOKEN", "FOXESS_SN", "FOXESS_WRITES", "NEWS_RSS", "TRMNL_URL",
              "HIVE_TOKEN", "HIVE_FARM_ID", "HIVE_WORKER_ID", "PEAK_GUARD"):
        os.environ.pop(k, None)
    os.environ.update(HOUSE_STATE=unitlib.temp_dir("t_house_real"), FOX_WRITE_GAP="0", **env)
    spec = importlib.util.spec_from_file_location("hb", BRIDGE); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    assert m.STATE == os.environ["HOUSE_STATE"] and not m.FOX_LAST.startswith("/var/"), "refusing: not using the temp state"
    m.trip_watch = lambda *a: None
    return m


ok = lambda c, msg: print(("PASS " if c else "FAIL ") + msg) or (c or sys.exit(1))
TOKEN, SN = "tok-fake-123", "SN-FAKE-9"
calls = []
STATE = {"window": {"enable1": "true", "startTime1": {"hour": 0, "minute": 0}, "endTime1": {"hour": 6, "minute": 0},
                    "enable2": "false", "startTime2": {"hour": 11, "minute": 0}, "endTime2": {"hour": 13, "minute": 30}},
         "soc": {"minSoc": 15, "minSocOnGrid": 20}, "fox_errno": 0, "trmnl_code": 200}


class R(io.BytesIO): pass


def fake_urlopen(req, timeout=None):
    url, method = req.full_url, req.get_method()
    body = json.loads(req.data) if req.data else None
    calls.append((time.time(), method, url, body, dict(req.header_items())))
    if url.startswith("https://www.foxesscloud.com"):
        path = url.split("foxesscloud.com")[1].split("?")[0]
        h = {k.lower(): v for k, v in req.header_items()}
        exp = hashlib.md5(fr"{path}\r\n{TOKEN}\r\n{h['timestamp']}".encode()).hexdigest()
        if h["signature"] != exp: return R(json.dumps({"errno": 40256, "msg": "illegal signature"}).encode())
        if STATE["fox_errno"]: return R(json.dumps({"errno": STATE["fox_errno"], "msg": "no permission"}).encode())
        res = {"/op/v1/device/real/query": [{"deviceSN": SN, "datas": [
                   {"variable": "pvPower", "value": 3.1}, {"variable": "loadsPower", "value": 0.8},
                   {"variable": "gridConsumptionPower", "value": 0.0}, {"variable": "feedinPower", "value": 2.0},
                   {"variable": "SoC", "value": 71}]}],
               "/op/v0/device/battery/soc/get": STATE["soc"],
               "/op/v0/device/battery/forceChargeTime/get": STATE["window"]}.get(path)
        if path.endswith("/set"):
            if "forceChargeTime" in path: STATE["window"] = {k: v for k, v in body.items() if k != "sn"}
            else: STATE["soc"] = {k: v for k, v in body.items() if k != "sn"}
            res = None
        return R(json.dumps({"errno": 0, "msg": "success", "result": res}).encode())
    if url.startswith("https://api2.hiveos.farm"):
        if method == "GET":
            return R(json.dumps({"id": 7, "name": "rig1", "stats": {"online": True, "miner_start_time": 1797600000, "power_draw": 402},
                                 "miners_summary": {"hashrates": [{"miner": "lolminer", "algo": "etchash", "hash": 95200}]},
                                 "gpu_stats": [{"temp": 60}, {"temp": 63}]}).encode())
        return R(b"")
    if url.startswith("https://trmnl.com"):
        if STATE["trmnl_code"] != 200:
            raise urllib.error.HTTPError(url, STATE["trmnl_code"], "x", {}, io.BytesIO(b""))
        return R(b'{"message":null}')
    if url.startswith("https://news.example"):
        return R(b"<rss><channel><item><title>A &amp; B</title><description>&lt;p&gt;Hi&lt;/p&gt;</description></item></channel></rss>")
    raise AssertionError(url)


def window(m, start, end):
    return m.battery_write(f"/battery/charge-window/{start}/{end}")


def min_soc(m, v):
    return m.battery_write(f"/battery/min-soc/{v}")


# 1. HOUSE_MOCK=1 wins over filled keys: no outside call at all
m = load(HOUSE_MOCK="1", FOXESS_TOKEN=TOKEN, FOXESS_SN=SN, FOXESS_WRITES="1", TRMNL_URL="https://trmnl.com/api/custom_plugins/fake-plugin")
m.urllib.request.urlopen = fake_urlopen
m.solar_now(); window(m, "1700", "2100"); m.display({"title": "t", "items": []})
ok(not calls and m.WRITES_MOCK, "HOUSE_MOCK=1: everything mock, no outside calls")
# 2. placeholders keep a service mock
m = load(HOUSE_MOCK="0", FOXESS_TOKEN="PASTE_FOXESS_API_KEY", FOXESS_SN=SN, TRMNL_URL="https://trmnl.com/api/custom_plugins/PASTE_PLUGIN_UUID",
         HIVE_TOKEN="x", HIVE_FARM_ID="PASTE_FARM_ID", HIVE_WORKER_ID="1")
ok(not (m.FOX_LIVE or m.TRMNL_LIVE or m.RIG_LIVE), "placeholder values leave services mock")
# 3. reads live, writes mock
m = load(HOUSE_MOCK="0", FOXESS_TOKEN=TOKEN, FOXESS_SN=SN)
m.urllib.request.urlopen = fake_urlopen
s = m.solar_now()
ok(s == {"pv_kw": 3.1, "load_kw": 0.8, "grid_import_kw": 0.0, "export_kw": 2.0, "battery_pct": 71, "battery_kw": None, "mock": False}, f"real solar normalised: {s}")
b = m.battery_soc()
ok(b["battery_pct"] == 71 and b["min_soc"] == 10 and b["settings"] == "mock", f"reads live, settings mock: {b}")
n = len(calls); code, r = window(m, "0100", "0500")
ok(code == 200 and r["mock"] is True and len(calls) == n, "FOXESS_WRITES unset: window write stays mock")
ok(m.get_window()["start"] == "01:00" and m.get_window()["mock"] is True, "the mock window shows the path's values")
ok(m.WRITES_MOCK, "tests still allowed (all writes mock)")
m.solar_now(); m.battery_soc()
ok(len([c for c in calls if "real/query" in c[2]]) == 1, "read cache: one real/query for repeated reads")
# 4. real writes
calls.clear()
m = load(HOUSE_MOCK="0", FOXESS_TOKEN=TOKEN, FOXESS_SN=SN, FOXESS_WRITES="1")
m.urllib.request.urlopen = fake_urlopen
w = m.get_window()
ok(w == {"enabled": True, "start": "00:00", "end": "06:00", "mock": False}, f"real window normalised, string flags parsed: {w}")
STATE["window"]["enable2"] = "true"; m.forget("window")
ok(m.get_window().get("second_window") == {"start": "11:00", "end": "13:30"}, "second window shown when on")
for bad in (("1700", "2100"), ("1500", "1630"), ("2030", "0200"), ("2200", "1700")):
    code, r = window(m, *bad)
    ok(code == 409, f"peak guard refuses /battery/charge-window/{bad[0]}/{bad[1]}")
n = len(calls)
code, r = window(m, "0030", "0600")
sets = [c for c in calls[n:] if c[2].endswith("/set")]
ok(code == 200 and len(sets) == 1, "off-peak window written once")
body = sets[0][3]
ok(body["sn"] == SN and body["startTime1"] == {"hour": 0, "minute": 30} and body["endTime1"] == {"hour": 6, "minute": 0}
   and body["enable2"] is True and body["startTime2"] == {"hour": 11, "minute": 0}, f"window 2 preserved: {body}")
ok(m.get_window()["start"] == "00:30", "read after write is fresh (cache invalidated)")
code, r = min_soc(m, 12)
ok(code == 200 and STATE["soc"] == {"minSoc": 12, "minSocOnGrid": 12}, f"min soc: on-grid set, off-grid lowered to fit: {STATE['soc']}")
code, r = min_soc(m, 30)
ok(STATE["soc"] == {"minSoc": 12, "minSocOnGrid": 30}, f"min soc raise keeps off-grid reserve: {STATE['soc']}")
n = len(calls); code, r = min_soc(m, 100)
ok(code == 409 and len(calls) == n and STATE["soc"]["minSocOnGrid"] == 30, "min soc 100 refused by the guard (grid charge)")
n = len(calls); code, r = m.battery_write("/battery/min-soc/020")
ok(code == 404 and len(calls) == n, "a non-canonical spelling (/battery/min-soc/020) is 404 and calls nothing")
ok(not m.WRITES_MOCK, "tests refused when writes are real")
# throttle: consecutive FoxESS calls spaced >= 1.1 s (reads) / 2.1 s before a write
ts = [c[0] for c in calls if "foxesscloud" in c[2]]
gaps = [round(b - a, 2) for a, b in zip(ts, ts[1:])]
ok(all(g >= 1.05 for g in gaps), f"FoxESS calls spaced out: {gaps}")
# errors: no token or serial reach the agent
STATE["fox_errno"] = 41808; m.forget("real")
code, txt = unitlib.http(m.H, "GET", "/solar/now")
ok(code == 502 and TOKEN not in txt and SN not in txt and "41808" in txt, f"FoxESS error -> 502 without secrets: {txt}")
STATE["fox_errno"] = 40404; m.forget("real")
try: m.solar_now(); ok(False, "expected rate limit")
except m.Upstream as e: ok("10 min" in str(e), f"rate limit pauses FoxESS: {e}")
n = len(calls)
try: m.solar_now(); ok(False, "expected pause")
except m.Upstream as e: ok(len(calls) == n and "paused" in str(e), "no calls while paused")
m.fox_pause = 0
STATE["fox_errno"] = 0
# 5. TRMNL + news + rig
calls.clear()
m = load(HOUSE_MOCK="0", TRMNL_URL="https://trmnl.com/api/custom_plugins/0a1b2c3d-1111-2222-3333-444455556666",
         NEWS_RSS="https://news.example/rss", HIVE_TOKEN="hive-fake-token", HIVE_FARM_ID="123", HIVE_WORKER_ID="7")
m.urllib.request.urlopen = fake_urlopen
ok(m.TRMNL_LIVE and m.NEWS_LIVE and m.RIG_LIVE and not m.WRITES_MOCK, "trmnl/news/rig live")
code, r = m.display({"title": "Battery 71%", "items": ["a", "b"]})
p = [c for c in calls if "trmnl" in c[2]][0]
mv = p[3]["merge_variables"]
ok(code == 200 and mv["note"] == "Battery 71%" and [i["title"] for i in mv["items"]] == ["a", "b"] and len(mv["updated"]) == 5
   and mv["battery"] == {"pct": 63, "kw": 0.8, "state": "charging"} and mv["solar_kw"] == 4.2 and "date" in mv and mv["mock"] is True, f"TRMNL push body: {mv}")
code, r = m.display({"title": "x", "items": []})
ok(code == 429 and len([c for c in calls if "trmnl" in c[2]]) == 1, "second push within 10 min refused locally")
m.last_display = 0; STATE["trmnl_code"] = 429
ok(m.display({"title": "x", "items": []})[0] == 429, "TRMNL 429 passed through")
STATE["trmnl_code"] = 200
ok(m.display({"title": "x", "items": ["y" * 140] * 20})[0] in (200, 400), "oversize digest handled")
n = m.news()
ok(n["items"] == [{"title": "A & B", "summary": "Hi", "source": m.news_source(), "published": None}] and m.news_source() == "EXAMPLE" and n["mock"] is False, f"news unescaped + stripped: {n}")
r = m.rig_stats()
ok(r["online"] and r["state"] == "on" and r["hashrate"] == "95.2 MH/s" and r["gpu_temps_c"] == [60, 63] and r["mock"] is False
   and "lolminer" not in json.dumps(r) and "etchash" not in json.dumps(r), f"rig stats (kH/s scaled, no miner or algorithm name): {r}")
g = [c for c in calls if "hiveos" in c[2]][0]
ok(g[2] == "https://api2.hiveos.farm/api/v2/farms/123/workers/7" and g[4].get("Authorization") == "Bearer hive-fake-token", "rig GET path + bearer")
code, r = m.rig_command("stop")({})
cmd = [c for c in calls if "hiveos" in c[2] and c[1] == "POST"][0]
ok(code == 200 and cmd[2].endswith("/farms/123/workers/7/command") and cmd[3] == {"command": "miner", "data": {"action": "stop"}}, f"rig stop command: {cmd[3]}")
print("ALL PASS")
