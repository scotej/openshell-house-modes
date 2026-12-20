"""AC: path parsing, mock commands and guards, and LiveAC against a fake AirTouch client.
usage: python3 tests/unit/t_ac.py [bin dir]       (default: the repo's bin/)

The live part needs the airtouch2 library (requirements.txt) for its enums; the client itself is
a fake, so nothing connects to an AirTouch console (the host below is a documentation address,
and the network guard in unitlib refuses anything but loopback). Without airtouch2 the parsing
and mock parts run, and the suite exits 77 (skipped) for the live part."""
import asyncio, importlib.util, os, sys, time, types
sys.dont_write_bytecode = True                 # no __pycache__ in tests/unit or bin/
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unitlib

BIN = unitlib.setup("t_ac")
sys.path.insert(0, BIN)
import house_ac as A

ok = lambda c, m: print(("PASS " if c else "FAIL ") + m) or (c or sys.exit(1))

# --- parsing
ok(A.parse("/ac/power/on") == ("power", "on") and A.parse("/ac/setpoint/22") == ("setpoint", 22), "parse power/setpoint")
ok(A.parse("/ac/zone/main-bed/damper/50") == ("damper", "main-bed", 50) and A.parse("/ac/zone/study/off") == ("zone", "study", "off"), "parse zones")
for bad in ("/ac/power/maybe", "/ac/setpoint/22.5", "/ac/setpoint/-1", "/ac/zone/a/b/c", "/ac/mode/", "/ac/../battery", "/ac/setpoint/220"):
    ok(A.parse(bad) is None, f"rejects {bad}")


class Up(Exception): pass


logs = []
m = A.MockAC(logs.append, Up, "18-28")
ok(m.command("/ac/setpoint/22")[0] == 200 and m.status()["setpoint"] == 22, "mock setpoint 22")
code, r = m.command("/ac/setpoint/30"); ok(code == 409 and m.status()["setpoint"] == 22, "bridge refuses 30 (range guard)")
ok(m.command("/ac/mode/heat")[0] == 200 and m.command("/ac/mode/warm")[0] == 400, "mode heat ok, unknown mode 400")
ok(m.command("/ac/fan/turbo")[0] == 400, "fan not supported -> 400")
ok(m.command("/ac/zone/study/on")[0] == 200 and [z for z in m.status()["zones"] if z["zone"] == "study"][0]["on"], "zone on")
ok(m.command("/ac/zone/garage/on")[0] == 400, "unknown zone 400")
ok(m.command("/ac/zone/study/damper/55")[0] == 200 and m.command("/ac/zone/study/damper/52")[0] == 400, "damper steps of 5")
m.sent = [time.time()] * A.PER_HOUR
ok(m.command("/ac/power/on")[0] == 429, "hourly cap -> 429")
ok(m.command("/ac/power/off")[0] == 200 and m.command("/ac/zone/study/off")[0] == 200, "cap never blocks switching off")
for bad in ("/ac/setpoint/022", "/ac/setpoint/05", "/ac/zone/study/damper/050", "/ac/zone/study/damper/000", "/ac/mode/heat\n", "/ac/zone/study/damper/105"):
    ok(A.parse(bad) is None, f"one path per command: rejects {bad!r}")
ok(A.parse("/ac/zone/study/damper/0") == ("damper", "study", 0) and A.parse("/ac/zone/study/damper/100") == ("damper", "study", 100), "damper 0 and 100 parse")

# --- LiveAC against a fake airtouch2 client
try:
    from airtouch2.protocol.at2plus.enums import AcPower, AcMode, AcFanSpeed, GroupPower, AcSetMode
except ImportError:
    print("SKIP live AC part: the airtouch2 library is not installed (pip install -r requirements.txt)")
    sys.exit(77)
state = {"drop_next": 0, "silent": False, "sent": [], "hang": False}


class St:  # minimal status objects
    def __init__(self, **k): self.__dict__.update(k)


def ac_status(**k):
    d = dict(id=0, power=AcPower.OFF, mode=AcMode.COOL, fan_speed=AcFanSpeed.LOW, set_point=23.0, temperature=30.0, error=0)
    d.update(k); return St(**d)


class FakeAc:
    def __init__(self, c):
        self.c, self.status = c, ac_status()
        self.ability = St(name="Daikin", supported_modes=[AcSetMode.AUTO, AcSetMode.HEAT, AcSetMode.DRY, AcSetMode.FAN, AcSetMode.COOL],
                          supported_fan_speeds=[AcFanSpeed.LOW, AcFanSpeed.MEDIUM, AcFanSpeed.HIGH])
    async def wait_until_ready(self): return
    async def _apply(self, **k):
        if state["hang"]:                   # the library stuck reconnecting a dead socket
            await asyncio.sleep(3600)
        state["sent"].append(k)
        if state["drop_next"]:
            state["drop_next"] -= 1; return
        s = dict(self.status.__dict__); s.update(k); self.status = St(**s)
    async def turn_on(self): await self._apply(power=AcPower.ON)
    async def turn_off(self): await self._apply(power=AcPower.OFF)
    async def set_mode(self, m): await self._apply(mode=AcMode(int(m)))
    async def set_fan_speed(self, f): await self._apply(fan_speed=AcFanSpeed(int(f)))
    async def set_setpoint(self, v): await self._apply(set_point=float(v))


class FakeGroup:
    def __init__(self, i, n, on): self.name, self.status = n, St(id=i, power=GroupPower.ON if on else GroupPower.OFF, damp=100)
    async def turn_on(self, damp=None): self.status = St(id=self.status.id, power=GroupPower.ON, damp=self.status.damp)
    async def turn_off(self): self.status = St(id=self.status.id, power=GroupPower.OFF, damp=self.status.damp)
    async def set_damp(self, d): self.status = St(id=self.status.id, power=self.status.power, damp=d)


clients = []


class FakeClient:
    def __init__(self, host):
        assert host == FAKE_HOST, host
        self.host = host; clients.append(self)
        self.aircons_by_id = {0: FakeAc(self)}
        self.groups_by_id = {i: FakeGroup(i, n, on) for i, (n, on) in enumerate([("Master", False), ("Family", True), ("Living", True), ("Bedroom", True)])}
        self.stopped = False
    async def connect(self): return True
    def run(self): pass
    async def wait_for_ac(self, timeout=5): return
    async def stop(self): self.stopped = True
    async def send(self, msg):
        if not state["silent"]:             # a status request answers with a fresh status object
            a = self.aircons_by_id[0]; a.status = St(**a.status.__dict__)


FAKE_HOST = "192.0.2.10"                    # TEST-NET-1 (RFC 5737): never a real console
mod = types.ModuleType("airtouch2.at2plus.At2PlusClient"); mod.At2PlusClient = FakeClient
sys.modules["airtouch2.at2plus.At2PlusClient"] = mod
A.LiveAC.POLL, A.LiveAC.ANSWER, A.LiveAC.CONFIRM, A.LiveAC.GAP, A.LiveAC.SEND, A.LiveAC.DEADLINE = 1, 1, 0.5, 0.05, 0.5, 4
live = A.LiveAC(FAKE_HOST, logs.append, Up, "18-28")
for _ in range(50):
    if live.ready: break
    time.sleep(0.1)
ok(live.ready, "live: connected")
s = live.status()
ok(s["power"] == "off" and s["mode"] == "cool" and s["fans"] == ["low", "medium", "high"] and [z["zone"] for z in s["zones"]] == ["master", "family", "living", "bedroom"], f"live status {s['power']} {s['mode']} zones")
code, r = live.command("/ac/setpoint/24"); ok(code == 200 and r["confirmed"] and live.status()["setpoint"] == 24, "live setpoint 24 confirmed")
state["drop_next"] = 1
code, r = live.command("/ac/mode/heat"); ok(code == 200 and live.status()["mode"] == "heat" and len([x for x in state["sent"] if "mode" in x]) == 2, "dropped command resent once and confirmed")
state["drop_next"] = 2; n = len(clients)
code, r = live.command("/ac/power/on"); ok(code == 502 and "did not confirm" in r["error"], "twice dropped -> 502 not confirmed")
time.sleep(0.5)
ok(len(clients) == n, "console still answers status: no needless rebuild after an unconfirmed command")
state["hang"] = True; before = (len(state["sent"]), live.status()["power"]); t = time.time()
code, r = live.command("/ac/power/on")
ok(code == 502 and time.time() - t < 5, f"send stuck in the library -> 502 within the deadline ({time.time() - t:.1f}s)")
state["hang"] = False
for _ in range(120):
    if len(clients) > n and live.ready: break
    time.sleep(0.1)
ok(len(clients) > n and clients[n - 1].stopped, "a command the console stopped answering rebuilt the connection")
time.sleep(1.5)
ok(len(state["sent"]) == before[0] and live.status()["power"] == before[1], "the stuck command never arrived later")
live.STALE = -1
try:
    live.status(); ok(False, "stale status refused")
except Up as e:
    ok("stopped answering" in str(e), "status nobody refreshed is refused, not served as current")
del live.STALE
code, r = live.command("/ac/zone/master/damper/50"); ok(code == 200 and [z for z in live.status()["zones"] if z["zone"] == "master"][0]["damper"] == 50, "live damper")
state["silent"] = True; n = len(clients)
for _ in range(120):
    if len(clients) > n: break
    time.sleep(0.1)
ok(len(clients) > n, "keep-alive with no answer rebuilt the connection")
state["silent"] = False
ok(not any("PASTE" in l for l in logs), "logs clean")
print("ALL PASS")
