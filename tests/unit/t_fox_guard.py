"""FoxESS write safeguards on the values-in-path API: no-op skipped, 15-min gap, trip watch
pauses writes, pause file refuses.
usage: python3 tests/unit/t_fox_guard.py [bin dir]       (default: the repo's bin/)

The bridge is loaded in real-write mode against a fake FoxESS (urlopen is replaced; the network
guard in unitlib refuses anything else). Writes go through battery_write(path), exactly as the
HTTP handler passes them: POST /battery/charge-window/HHMM/HHMM."""
import copy, importlib.util, io, json, os, sys, time
sys.dont_write_bytecode = True                 # no __pycache__ in tests/unit or bin/
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unitlib

BIN = unitlib.setup("t_fox_guard")
ST = unitlib.STATE
TOKEN, SN = "tok-fake-123", "SN-FAKE-1"
os.environ.update(HOUSE_MOCK="0", FOXESS_TOKEN=TOKEN, FOXESS_SN=SN, FOXESS_WRITES="1", HOUSE_STATE=ST)
spec = importlib.util.spec_from_file_location("hb", BIN + "/house-bridge.py"); hb = importlib.util.module_from_spec(spec); spec.loader.exec_module(hb)
assert hb.FOX_PAUSED.startswith(ST) and hb.FOX_WRITES, "refusing: the bridge is not using the temp state"
ok = lambda c, m: print(("PASS " if c else "FAIL ") + m) or (c or sys.exit(1))
FC = {"fdPwr": 5000.0, "fdSoc": 60.0, "minSocOnGrid": 15.0, "maxSoc": 95.0}
PLAN = {"enable": 1, "maxGroupCount": 96, "groups": [
    {"startHour": 0, "startMinute": 0, "endHour": 5, "endMinute": 59, "workMode": "ForceCharge", "extraParam": FC},
    {"startHour": 0, "startMinute": 0, "endHour": 23, "endMinute": 59, "workMode": "SelfUse", "extraParam": {}}]}
S = {"running": 163, "writes": 0}


class R(io.BytesIO): pass


def fake(req, timeout=None):
    assert req.full_url.startswith(hb.FOX + "/"), req.full_url
    path = req.full_url[len(hb.FOX):].split("?")[0]; body = json.loads(req.data) if req.data else None
    if path == "/op/v1/device/scheduler/get/flag": res = {"enable": True}
    elif path == "/op/v3/device/scheduler/get": res = copy.deepcopy(PLAN)
    elif path == "/op/v3/device/scheduler/enable": S["writes"] += 1; PLAN["groups"] = body["groups"]; res = None
    elif path == "/op/v1/device/real/query": res = [{"datas": [{"variable": "runningState", "value": S["running"]}]}]
    else: raise AssertionError(path)
    return R(json.dumps({"errno": 0, "result": res}).encode())


hb.urllib.request.urlopen = fake
real_sleep = time.sleep
hb.time.sleep = lambda s: real_sleep(min(s, 0.01))
hb.FOX_TRIP_WATCH = (0.2, 0.4); hb.FOX_TRIP_RETRY = 0.01


def window(start, end):
    """POST /battery/charge-window/<start>/<end>, as the handler passes it on."""
    return hb.battery_write(f"/battery/charge-window/{start}/{end}")


code, r = window("0000", "0600")
ok(code == 200 and r.get("unchanged") and S["writes"] == 0, "same window: no write at all")
code, r = window("0030", "0600")
ok(code == 200 and S["writes"] == 1, "first change written")
code, r = window("0100", "0600")
ok(code == 429 and S["writes"] == 1 and "minutes" in r["error"], f"second change within 15 min refused: {r}")
code, r = hb.battery_write("/battery/charge-window")
ok(code == 404 and S["writes"] == 1, "the old body-form path is 404 and writes nothing")
real_sleep(1.0)
ok(not os.path.exists(f"{ST}/fox-writes-paused"), "inverter stayed on-grid: writes not paused")
hb.fox_last_write = 0; S["running"] = 162
code, r = window("0000", "0600")
ok(code == 200 and S["writes"] == 2, "change back written")
for _ in range(50):
    if os.path.exists(f"{ST}/fox-writes-paused"): break
    real_sleep(0.05)
ok(os.path.exists(f"{ST}/fox-writes-paused"), "inverter went to 162 after the write: pause file written")
hb.fox_last_write = 0; S["running"] = 163
code, r = window("0030", "0600")
ok(code == 503 and "paused" in r["error"] and S["writes"] == 2, f"paused: refused with 503: {r['error'][:90]}")
os.remove(f"{ST}/fox-writes-paused")
code, r = window("0030", "0600")
ok(code == 200 and S["writes"] == 3, "pause file removed: writes work again")
ok(not any(x in json.dumps(r) for x in (TOKEN, SN)), "no key or serial in answers")
real_sleep(0.6)                              # let the last trip watch finish
print("ALL PASS")
