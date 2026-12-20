# /opt/house/bin/house_ac.py
"""The air conditioner for the house bridge: a Polyaire AirTouch 2+ on the home network
(local TCP port 9200, library `airtouch2`), or a mock one.

Every command is its own path, so OpenShell's method/path rules decide which commands each
house mode allows (the presets), and a vaccine can deny exactly the commands an attack tried:
    GET  /ac                                   status and zones
    POST /ac/power/on | /ac/power/off
    POST /ac/mode/<auto|heat|dry|fan|cool>
    POST /ac/fan/<speed>                       speeds this AC supports (GET /ac lists them)
    POST /ac/setpoint/<whole degrees>          e.g. /ac/setpoint/22
    POST /ac/zone/<zone>/on | /off             zone ids from GET /ac, e.g. /ac/zone/bedroom/off
    POST /ac/zone/<zone>/damper/<0-100>        steps of 5
Numbers are written plainly (22, never 022), so every command has exactly one path.
The bridge itself only checks that a command is valid for this AC and that a setpoint is
inside AC_SETPOINT_RANGE (default 18-28). Each command is read back from the console and
reported as confirmed or not (the AirTouch can drop a command without an error)."""
import asyncio, re, socket, struct, threading, time

MODES = ("auto", "heat", "dry", "fan", "cool")
POWER = {0: "off", 1: "on", 2: "away (off)", 3: "away (on)", 5: "sleep"}
MODE = {0: "auto", 1: "heat", 2: "dry", 3: "fan", 4: "cool", 8: "auto (heating)", 9: "auto (cooling)"}
FAN = {0: "auto", 1: "quiet", 2: "low", 3: "medium", 4: "high", 5: "powerful", 6: "turbo"}
CMD = re.compile(r"^/ac/(?:(power)/(on|off)|(mode)/([a-z]+)|(fan)/([a-z]+)|(setpoint)/([1-9]\d)"
                 r"|zone/([a-z0-9-]{1,24})/(?:(on|off)|damper/(0|[1-9]\d?|100)))$")
PER_HOUR = 60            # commands an hour; a looping agent gets 429, not a flapping compressor
NOT_READY = "air conditioner not connected yet (the bridge keeps retrying)"


def slug(name):
    return re.sub(r"[^a-z0-9]+", "-", str(name).lower()).strip("-")[:24] or "zone"


def parse(path):
    """('power', 'on') | ('mode', 'cool') | ('fan', 'low') | ('setpoint', 22) |
    ('zone', 'bedroom', 'on') | ('damper', 'bedroom', 50), or None."""
    m = CMD.fullmatch(path)
    if not m:
        return None
    g = m.groups()
    if g[0]:
        return ("power", g[1])
    if g[2]:
        return ("mode", g[3])
    if g[4]:
        return ("fan", g[5])
    if g[6]:
        return ("setpoint", int(g[7]))
    if g[9]:
        return ("zone", g[8], g[9])
    return ("damper", g[8], int(g[10]))


class AirCon:
    """Shared checks and the HTTP-facing calls. Subclasses supply snapshot() and apply()."""

    def __init__(self, log, upstream, setpoint_range):
        self.log, self.Upstream = log, upstream
        lo, hi = (int(x) for x in setpoint_range.split("-"))
        self.range = (lo, hi)
        self.sent, self.sent_lock = [], threading.Lock()  # times of recent commands

    def status(self):
        return {**self.snapshot(), "setpoint_range": list(self.range)}

    @staticmethod
    def safe(cmd):
        """Switching the AC or a zone off: never rate-limited (and never vaccinated, see immune.py),
        so a burned budget can never stop the house from turning the AC off."""
        return cmd == ("power", "off") or (cmd[0] == "zone" and cmd[2] == "off")

    def command(self, path):
        cmd = parse(path)
        if cmd is None:
            return 404, {"error": "not an AC command; see GET /ac and the house skill"}
        snap = self.snapshot()
        zones = {z["zone"]: z for z in snap["zones"]}
        kind = cmd[0]
        if kind == "mode" and cmd[1] not in snap["modes"]:
            return 400, {"error": f"this AC's modes are {', '.join(snap['modes'])}"}
        if kind == "fan" and cmd[1] not in snap["fans"]:
            return 400, {"error": f"this AC's fan speeds are {', '.join(snap['fans'])}"}
        if kind == "setpoint" and not self.range[0] <= cmd[1] <= self.range[1]:
            self.log(f"AC GUARD refused setpoint {cmd[1]}")
            return 409, {"error": f"refused: {cmd[1]} is outside {self.range[0]}-{self.range[1]} degrees"}
        if kind in ("zone", "damper") and cmd[1] not in zones:
            return 400, {"error": f"no zone '{cmd[1]}'; zones are {', '.join(zones)}"}
        if kind == "damper" and (cmd[2] > 100 or cmd[2] % 5):
            return 400, {"error": "damper is 0-100 in steps of 5"}
        with self.sent_lock:
            now = time.time()
            self.sent = [t for t in self.sent if now - t < 3600]
            if len(self.sent) >= PER_HOUR and not self.safe(cmd):
                return 429, {"error": f"more than {PER_HOUR} AC commands this hour; try later "
                                      "(switching off is always allowed)"}
            self.sent.append(now)               # switching off is never refused, but it still counts
        confirmed = self.apply(cmd)
        what = " ".join(str(x) for x in cmd)
        self.log(f"AC {what} ({'confirmed' if confirmed else 'NOT confirmed'})")
        if not confirmed:
            return 502, {"error": "the air conditioner did not confirm the change. It may still carry it "
                                  "out late, so check GET /ac before trying again", "command": what}
        try:
            ac = self.status()
        except self.Upstream as e:              # the change itself was confirmed: never report it as failed
            return 200, {"ok": True, "command": what, "confirmed": True, "ac": None,
                         "note": f"confirmed, but the read after it failed: {e}"}
        return 200, {"ok": True, "command": what, "confirmed": True, "ac": ac}


class MockAC(AirCon):
    def __init__(self, log, upstream, setpoint_range):
        super().__init__(log, upstream, setpoint_range)
        self.lock = threading.Lock()
        self.s = {"power": "off", "mode": "cool", "fan": "low", "setpoint": 24, "room_c": 26.5,
                  "zones": [{"zone": slug(n), "name": n, "on": on, "damper": 100}
                            for n, on in (("Living", True), ("Kitchen", True), ("Main bed", False), ("Study", False))]}

    def snapshot(self):
        with self.lock:
            s = self.s
            return {"power": s["power"], "mode": s["mode"], "fan": s["fan"], "setpoint": s["setpoint"],
                    "room_c": s["room_c"], "error": 0, "name": "Mock AC",
                    "zones": [dict(z) for z in s["zones"]], "modes": list(MODES),
                    "fans": ["low", "medium", "high"], "mock": True}

    def apply(self, cmd):
        with self.lock:
            k = cmd[0]
            if k in ("power", "mode", "fan", "setpoint"):
                self.s[k] = cmd[1]
            else:
                z = next(z for z in self.s["zones"] if z["zone"] == cmd[1])
                if k == "zone":
                    z["on"] = cmd[2] == "on"
                else:
                    z["damper"] = cmd[2]
        return True


class LiveAC(AirCon):
    """One long-lived connection on its own asyncio thread. A status request every POLL
    seconds keeps it alive (owners report the console going quiet after ~16 minutes idle).
    The library retries a dead socket forever inside send(), so every send here has a time
    limit; a keep-alive that gets no answer, or a command the console stops answering,
    rebuilds the connection (with a reset, so the kernel drops anything still unsent).
    A command has a deadline and nothing new is sent after it. Bytes the console already
    received can't be recalled, though: an unconfirmed command may still be carried out
    late. GET /ac says so for 90 s ("unconfirmed"), and the log records it if it happens."""
    POLL, ANSWER, CONFIRM, GAP, SEND, DEADLINE, PENDING = 120, 15, 6, 1.5, 4, 28, 90
    STALE = POLL + 30        # status older than this is not served as current

    def __init__(self, host, log, upstream, setpoint_range):
        super().__init__(log, upstream, setpoint_range)
        self.host, self.client, self.ready, self.last_cmd, self.fresh = host, None, False, 0.0, 0.0
        self.pending, self.pending_lock = None, threading.Lock()
        self.loop = asyncio.new_event_loop()
        self.started = threading.Event()
        threading.Thread(target=self._thread, daemon=True, name="airtouch").start()
        self.started.wait(5)

    # ----- connection -----
    def _thread(self):
        asyncio.set_event_loop(self.loop)
        self.kick = asyncio.Event()
        self.cmd_lock = asyncio.Lock()        # one command at a time; the link is never rebuilt mid-command
        self.started.set()
        self.loop.run_until_complete(self._main())

    async def _main(self):
        backoff = 5
        while True:
            try:
                async with self.cmd_lock:
                    await self._connect()
                backoff = 5
                while True:
                    try:
                        await asyncio.wait_for(self.kick.wait(), self.POLL)
                        raise ConnectionError("the console stopped answering a command")
                    except TimeoutError:
                        pass
                    if not await self._ping(self.client, self.ANSWER):
                        raise ConnectionError("no answer to the keep-alive status request")
                    self._check_pending(self.client)
            except Exception as e:
                self.ready = False
                self.log(f"AC link down ({type(e).__name__}: {str(e)[:100]}); retrying in {backoff}s")
                async with self.cmd_lock:
                    await self._close()
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 300)

    async def _connect(self):
        from airtouch2.at2plus.At2PlusClient import At2PlusClient
        c = At2PlusClient(self.host)
        if not await asyncio.wait_for(c.connect(), 15):
            raise ConnectionError("could not connect")
        self.client = c
        c.run()
        await c.wait_for_ac(timeout=15)
        await asyncio.wait_for(self._ac(c).wait_until_ready(), 20)
        await self._until(lambda: c.groups_by_id and all(g.name for g in c.groups_by_id.values()), 8)
        self.kick.clear()                     # a kick meant for the old link must not kill this one
        self.fresh = time.monotonic()
        self.ready = True
        self.log(f"AC link up: {self._ac(c).ability.name}, {len(c.groups_by_id)} zones")
        self._check_pending(c)

    async def _close(self):
        c, self.client = self.client, None
        if c is None:
            return
        try:                                  # reset, not a polite close: drop anything still unsent
            sock = c._client._writer.get_extra_info("socket")
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        except Exception:
            pass
        try:
            await asyncio.wait_for(c.stop(), 5)
        except Exception:
            pass

    async def _request_status(self, c):
        from airtouch2.protocol.at2plus.messages.AcStatus import AcStatusMessage
        from airtouch2.protocol.at2plus.messages.GroupStatus import GroupStatusMessage
        await c.send(AcStatusMessage([]))
        await c.send(GroupStatusMessage([]))

    async def _ping(self, c, wait, send_limit=None):
        """Ask the console for its status. True if it answered (a new status object) in time."""
        ac = self._ac(c)
        before = ac.status
        try:
            await asyncio.wait_for(self._request_status(c), send_limit or self.SEND)
        except (TimeoutError, OSError, RuntimeError):
            return False
        if await self._until(lambda: ac.status is not before, wait):
            self.fresh = time.monotonic()
            return True
        return False

    @staticmethod
    async def _until(check, seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if check():
                return True
            await asyncio.sleep(0.2)
        return bool(check())

    def _ac(self, c=None):
        c = c or self.client
        return c.aircons_by_id[min(c.aircons_by_id)]

    @staticmethod
    def _group(c, zone):
        return next((g for i, g in sorted(c.groups_by_id.items())
                     if slug(g.name or f"zone {i + 1}") == zone), None)

    def _matches(self, cmd, c):
        """Does the console's last reported state match this command?"""
        from airtouch2.protocol.at2plus.enums import AcFanSpeed
        st, k = self._ac(c).status, cmd[0]
        if k == "power":
            return int(st.power) == (1 if cmd[1] == "on" else 0)
        if k == "mode":
            return MODE.get(int(st.mode), "").split(" ")[0] == cmd[1]
        if k == "fan":
            return int(st.fan_speed) == int(AcFanSpeed[cmd[1].upper()])
        if k == "setpoint":
            return st.set_point is not None and round(st.set_point) == cmd[1]
        g = self._group(c, cmd[1])
        if g is None:
            return False
        if k == "zone":
            return (int(g.status.power) != 0) == (cmd[2] == "on")
        return g.status.damp == cmd[2]

    def _status_objects(self, cmd, c):
        """The status objects a command's answer replaces (new objects = the console answered)."""
        g = self._group(c, cmd[1]) if cmd[0] in ("zone", "damper") else None
        return (self._ac(c).status, g.status if g else None)

    def _check_pending(self, c):
        """An unconfirmed command the console may still carry out: log if it did, drop it after PENDING s."""
        with self.pending_lock:
            p = self.pending
            if p is None or c is None:
                return
            try:
                done = self._matches(p["cmd"], c)
            except Exception:
                done = False
            if done:
                self.log(f"AC {p['what']} was carried out LATE, after the bridge reported it unconfirmed")
                self.pending = None
            elif time.monotonic() > p["until"]:
                self.log(f"AC {p['what']} was never carried out")
                self.pending = None

    # ----- reads -----
    def snapshot(self):
        c = self.client
        if not self.ready or c is None:
            raise self.Upstream(NOT_READY)
        w = getattr(getattr(c, "_client", None), "_writer", False)
        if w is None or (w is not False and w.is_closing()):
            raise self.Upstream("the air conditioner connection just dropped; its current state is unknown "
                                "(the bridge keeps retrying)")
        if time.monotonic() - self.fresh > self.STALE:
            raise self.Upstream("the air conditioner has stopped answering; its current state is unknown "
                                "(the bridge keeps retrying)")
        self._check_pending(c)
        ac = self._ac(c)
        s, a = ac.status, ac.ability
        zones = [{"zone": slug(g.name or f"zone {i + 1}"), "name": g.name or f"Zone {i + 1}",
                  "on": int(g.status.power) != 0, "damper": g.status.damp}
                 for i, g in sorted(c.groups_by_id.items())]
        out = {"power": POWER.get(int(s.power), "unknown"), "mode": MODE.get(int(s.mode), "unknown"),
               "fan": FAN.get(int(s.fan_speed), "unknown"),
               "setpoint": None if s.set_point is None else round(s.set_point),
               "room_c": s.temperature, "error": s.error, "name": a.name if a else None,
               "zones": zones,
               "modes": [MODE[int(m)] for m in a.supported_modes if int(m) in MODE] if a else list(MODES),
               "fans": [FAN[int(f)] for f in a.supported_fan_speeds if int(f) in FAN] if a else [],
               "mock": False}
        p = self.pending
        if p:
            out["unconfirmed"] = (f"{p['what']} was sent at {p['at']} but not confirmed; "
                                  "the AC may still carry it out")
        return out

    # ----- writes -----
    def apply(self, cmd):
        deadline = time.monotonic() + self.DEADLINE
        fut = asyncio.run_coroutine_threadsafe(self._apply(cmd, deadline), self.loop)
        try:
            return fut.result(self.DEADLINE + self.SEND + 3)
        except TimeoutError:
            fut.cancel()                      # backstop: _apply already stops sending at its deadline
            raise self.Upstream("the air conditioner did not answer in time. The command may still have "
                                "been sent, so check GET /ac before trying again") from None

    async def _apply(self, cmd, deadline):
        from airtouch2.protocol.at2plus.enums import AcFanSpeed, AcSetMode
        left = lambda: deadline - time.monotonic()
        busy = "the air conditioner link is busy; nothing was sent, try again"
        if not self.ready:
            raise self.Upstream(NOT_READY)
        room = self.CONFIRM + self.GAP + self.SEND          # time a send still needs to be worth starting
        try:
            await asyncio.wait_for(self.cmd_lock.acquire(), max(0.1, left() - room))
        except TimeoutError:
            raise self.Upstream(busy) from None
        sent = False
        try:
            wait = self.last_cmd + self.GAP - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            c = self.client
            if not self.ready or c is None:
                raise self.Upstream(NOT_READY)
            ac, k = self._ac(c), cmd[0]
            if k == "power":
                send = ac.turn_on if cmd[1] == "on" else ac.turn_off
            elif k == "mode":
                mode = AcSetMode[cmd[1].upper()]
                send = lambda: ac.set_mode(mode)
            elif k == "fan":
                fan = AcFanSpeed[cmd[1].upper()]
                send = lambda: ac.set_fan_speed(fan)
            elif k == "setpoint":
                send = lambda: ac.set_setpoint(float(cmd[1]))
            else:
                g = self._group(c, cmd[1])
                if k == "zone":
                    send = g.turn_on if cmd[2] == "on" else g.turn_off
                else:
                    send = lambda: g.set_damp(cmd[2])
            # confirmed = the console answered after our send AND its state matches
            # (a cached state that already matched proves nothing)
            answered = False
            for attempt in (1, 2):                      # absolute commands, so a resend is safe
                if left() < self.CONFIRM + self.SEND:
                    break                               # too late to send and still confirm: send nothing more
                before = self._status_objects(cmd, c)
                fresh = lambda: any(a is not b for a, b in zip(self._status_objects(cmd, c), before))
                sent = True                             # the library writes before it can get stuck
                try:
                    await asyncio.wait_for(send(), min(self.SEND, max(0.1, left())))
                except (TimeoutError, OSError, RuntimeError):
                    break                               # dead socket: the library would retry forever
                self.last_cmd = time.monotonic()
                if await self._until(lambda: fresh() and self._matches(cmd, c),
                                     min(self.CONFIRM, max(0.5, left()))):
                    self.fresh = time.monotonic()
                    with self.pending_lock:
                        self.pending = None
                    return True
                if await self._ping(c, min(3, max(0.5, left())), min(self.SEND, max(0.1, left()))):
                    answered = True
                    if self._matches(cmd, c):           # the console answered after our send, and matches
                        with self.pending_lock:
                            self.pending = None
                        return True
            if not sent:
                raise self.Upstream(busy)               # nothing went out: say so, and leave the link alone
            self._unconfirmed(cmd)
            if not answered:
                self.kick.set()                         # the console stopped answering: rebuild the link
            return False
        except asyncio.CancelledError:
            if sent:                                    # cancelled after a send: same as unconfirmed
                self._unconfirmed(cmd)
                self.kick.set()
            raise
        finally:
            self.cmd_lock.release()

    def _unconfirmed(self, cmd):
        with self.pending_lock:
            self.pending = {"cmd": cmd, "what": " ".join(str(x) for x in cmd),
                            "at": time.strftime("%H:%M:%S"), "until": time.monotonic() + self.PENDING}


def make(env, log, upstream, live):
    rng = env.get("AC_SETPOINT_RANGE", "18-28")
    if live:
        return LiveAC(env["AC_HOST"].strip(), log, upstream, rng)
    return MockAC(log, upstream, rng)
