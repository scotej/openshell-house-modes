"""Fake-FoxESS test of the Mode Scheduler path: move the ForceCharge window, keep everything else.
usage: python3 tests/unit/t_house_sched.py [bin dir]       (default: the repo's bin/)

urlopen is a fake FoxESS (the network guard in unitlib refuses anything else) and state is a temp
dir. Writes go through battery_write(path): POST /battery/charge-window/HHMM/HHMM and
POST /battery/min-soc/N. The 15-minute gap and the trip watch have their own suite
(t_fox_guard), so here FOX_WRITE_GAP=0 and the watch is off."""
import copy, importlib.util, io, json, os, sys
sys.dont_write_bytecode = True                 # no __pycache__ in tests/unit or bin/
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unitlib

BIN = unitlib.setup("t_house_sched")
os.environ.update(HOUSE_MOCK="0", FOXESS_TOKEN="tok-fake-123", FOXESS_SN="SN-FAKE-1", FOXESS_WRITES="1",
                  FOX_WRITE_GAP="0", HOUSE_STATE=unitlib.STATE)
spec = importlib.util.spec_from_file_location("hb", BIN + "/house-bridge.py"); hb = importlib.util.module_from_spec(spec); spec.loader.exec_module(hb)
assert hb.FOX_PAUSED.startswith(unitlib.STATE) and hb.FOX_WRITES, "refusing: the bridge is not using the temp state"
hb.trip_watch = lambda *a: None   # the watch has its own suite (t_fox_guard); this fake FoxESS has no real/query
ok = lambda c, msg: print(("PASS " if c else "FAIL ") + msg) or (c or sys.exit(1))
FC = {"fdPwr": 5000.0, "minSocOnGrid": 15.0, "pvLimit": 22500.0, "reactivePower": 0.0, "exportLimit": 30000.0,
      "fdSoc": 60.0, "importLimit": 30000.0, "secondWorkMode": "Backup", "maxSoc": 95.0}
SU = {"fdPwr": 10000.0, "minSocOnGrid": 15.0, "pvLimit": 22500.0, "reactivePower": 0.0, "exportLimit": 30000.0,
      "fdSoc": 15.0, "importLimit": 30000.0, "maxSoc": 95.0}
ORIG = [{"startHour": 0, "startMinute": 0, "endHour": 5, "endMinute": 59, "workMode": "ForceCharge", "extraParam": FC},
        {"startHour": 0, "startMinute": 0, "endHour": 23, "endMinute": 59, "workMode": "SelfUse", "extraParam": SU}]
PLAN = {"enable": 1, "maxGroupCount": 96, "groups": copy.deepcopy(ORIG), "properties": {}}
sent = []


class R(io.BytesIO): pass


def fake(req, timeout=None):
    assert req.full_url.startswith(hb.FOX + "/"), req.full_url
    path = req.full_url[len(hb.FOX):].split("?")[0]
    body = json.loads(req.data) if req.data else None
    if path == "/op/v1/device/scheduler/get/flag": res = {"enable": True, "support": True}
    elif path == "/op/v3/device/scheduler/get": res = copy.deepcopy(PLAN)
    elif path == "/op/v3/device/scheduler/enable":
        sent.append(body); PLAN["groups"] = copy.deepcopy(body["groups"]); res = body
    else: raise AssertionError(path)
    return R(json.dumps({"errno": 0, "msg": "success", "result": res}).encode())


hb.urllib.request.urlopen = fake
hb.time.sleep = lambda s: None       # skip throttle waits and the 5 s read-back wait


def window(start, end):
    return hb.battery_write(f"/battery/charge-window/{start}/{end}")


w = hb.get_window()
ok(w == {"enabled": True, "start": "00:00", "end": "06:00", "charge_to_pct": 60.0, "power_kw": 5.0, "source": "inverter Mode Scheduler", "mock": False}, f"window read from the scheduler: {w}")
code, r = window("0030", "0600")
g = sent[-1]["groups"]
ok(code == 200 and r["confirmed"] and sent[-1]["isDefault"] is False, f"move accepted and confirmed: {r}")
ok(g[0] == {"workMode": "ForceCharge", "extraParam": FC, "startHour": 0, "startMinute": 30, "endHour": 5, "endMinute": 59}, f"charge slot moved, params kept: {g[0]}")
ok(g[1] == ORIG[1] and len(g) == 2, "Self Use slot sent back exactly")
code, r = window("2200", "0600")
g = sent[-1]["groups"]
ok([(x["startHour"], x["startMinute"], x["endHour"], x["endMinute"], x["workMode"]) for x in g] ==
   [(22, 0, 23, 59, "ForceCharge"), (0, 0, 5, 59, "ForceCharge"), (0, 0, 23, 59, "SelfUse")], f"cross-midnight split into two slots: {[(x['startHour'], x['endHour']) for x in g]}")
hb.forget("plan")
ok(hb.get_window()["start"] == "22:00" and hb.get_window()["end"] == "06:00", "split window reads back as one 22:00-06:00")
code, r = window("0000", "0600")
ok(PLAN["groups"] == ORIG, "moving back restores the original plan exactly")
n = len(sent)
code, r = window("2200", "0000")
ok(code == 200 and [(x["startHour"], x["endHour"], x["endMinute"]) for x in sent[-1]["groups"]][:1] == [(22, 23, 59)]
   and len(sent[-1]["groups"]) == 2, "a window ending at midnight (/2200/0000) is one 22:00-23:59 slot")
code, r = window("0000", "0600")
ok(PLAN["groups"] == ORIG, "and back again")
n = len(sent)
for bad in (("1700", "2100"), ("1200", "1700"), ("2000", "0600")):
    code, r = window(*bad)
    ok(code == 409 and len(sent) == n, f"peak guard refuses /battery/charge-window/{bad[0]}/{bad[1]} before any write")
code, r = hb.battery_write("/battery/min-soc/20")
ok(code == 409 and "schedule" in r["error"] and len(sent) == n, "min soc not touched in scheduler mode")
PLAN["groups"] = [copy.deepcopy(ORIG[1])]; hb.forget("plan")
code, r = window("0100", "0500")
ok(code == 409 and len(sent) == n, "no charge slot to move: refused, nothing written")
print("ALL PASS")
