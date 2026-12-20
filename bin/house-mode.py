#!/usr/bin/env python3
# /opt/house/bin/house-mode.py
"""Owns the house mode. Swaps the OpenShell house-mode preset on the sparky sandbox.
Runs on the host. No house preset gives the agent a route to it.

Two doors:
  phone  (TS_IP:8790, X-House-Key):  POST /mode, POST /unlock, POST /clear-vaccine, GET /mode
  falcon (127.0.0.1:8791, X-House-Lock): POST /lockdown, POST /vaccinate, POST /reapply
         Everything on this door only ever tightens: it is the one exposed to the internet.
Every switch removes the other mode presets before adding the new one, so a failed switch
leaves the agent with no house access rather than too much (fail closed), and every switch
is checked against what NemoClaw says is loaded afterwards.
The vaccine is a separate preset, house-vaccine, of OpenShell deny rules. It stays
loaded across mode switches, and a deny beats any mode's allow, until the homeowner clears it."""
import fcntl, hmac, json, os, re, subprocess, sys, threading, time, urllib.error, urllib.request
from contextlib import contextmanager
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SANDBOX = os.environ.get("HOUSE_SANDBOX", "sparky")
PRESETS = os.environ.get("HOUSE_PRESETS", "/opt/house/presets")
STATE_DIR = os.environ.get("HOUSE_STATE", "/var/lib/house")
STATE = f"{STATE_DIR}/state.json"
VACCINE = f"{STATE_DIR}/vaccine.json"
VACCINE_YAML = f"{STATE_DIR}/house-vaccine.yaml"
VACCINE_NEXT = f"{STATE_DIR}/house-vaccine.next.yaml"
VACCINE_LOCK = f"{STATE_DIR}/vaccine.lock"            # shared with immune.py
SIEM_LOG = os.environ.get("HOUSE_SIEM_LOG", "/var/log/house/house.jsonl")
IMMUNE_BIN = os.environ.get("HOUSE_IMMUNE", "/opt/house/bin/immune.py")
MODES = ["home", "night", "away", "vacation"]   # least to most strict
MODE_PRESETS = {f"house-{m}" for m in MODES}
NIGHT_START, NIGHT_END = (22, 30), (6, 30)      # local time: the unit sets TZ=Australia/Melbourne
ENV = os.environ
LOCK = threading.RLock()        # every policy change; re-entrant so /reapply reads and applies atomically
IMMUNE = {"proc": None, "again": None}
IMMUNE_LOCK = threading.Lock()
LOADED = re.compile(r"●\s+(house-[a-z0-9-]+)")
VACCINE_PORTS = {"house": 8787, "mail": 8789}
WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
SAFE_PATH = re.compile(r"(?:/(?!\.{1,2}(?:/|$))[A-Za-z0-9._~-]+)+")   # always used with fullmatch
MAIL_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
RIG_STOP_TIMEOUT = 45                           # seconds; the bridge's HiveOS call allows 20 per socket step


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def clean(text, n):
    """One printable line of at most n characters (for anything that came from outside)."""
    s = re.sub(r"[^\x20-\x7e]+", " ", str(text or "")).strip()
    return s if len(s) <= n else s[:n - 3] + "..."


def load_state():
    try:
        with open(STATE) as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return {"mode": None, "locked": False}


def save_state(s):
    with open(STATE + ".tmp", "w") as f:
        json.dump(s, f)
    os.replace(STATE + ".tmp", STATE)


def is_night(now=None):
    now = now or datetime.now()
    t = (now.hour, now.minute)
    return t >= NIGHT_START or t < NIGHT_END


def configured(name):
    v = ENV.get(name, "")
    return bool(v) and not v.startswith("PASTE")


def notify(text):
    """House alerts go to Telegram from the host. The agent has no route to this."""
    text = text[:3900]
    if not (configured("TELEGRAM_BOT_TOKEN") and configured("TELEGRAM_CHAT_ID")):
        log("alert (Telegram not configured):", text.replace("\n", " | "))
        return
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{ENV['TELEGRAM_BOT_TOKEN']}/sendMessage",
        json.dumps({"chat_id": ENV["TELEGRAM_CHAT_ID"], "text": text,
                    "link_preview_options": {"is_disabled": True}}).encode(),
        {"Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req, timeout=10).read()
    except Exception as e:                      # never log the URL: it holds the bot token
        log(f"telegram alert failed: {type(e).__name__}: {getattr(e, 'code', '')}")


def under_test():
    # tests/lib.sh touches this marker while a suite runs (removed at its end; ignored after 2 h).
    try:
        return time.time() - os.path.getmtime(f"{STATE_DIR}/testing") < 2 * 3600
    except OSError:
        return False


def hec(obj):
    # One JSON line per event; the LogScale Collector on sparky ships it to Falcon.
    # Events a test suite causes carry house_test, so the Falcon rules never act on them.
    ev = {"source": "house-mode", "time": int(time.time() * 1000), **obj}
    if under_test():
        ev["house_test"] = True
    line = json.dumps(ev)
    try:
        with open(SIEM_LOG, "a") as f:
            f.write(line + "\n")
    except OSError as e:
        log(f"siem log failed: {e}")


def policy(*args):
    return subprocess.run(["nemoclaw", SANDBOX, "policy", *args], capture_output=True,
                          stdin=subprocess.DEVNULL, text=True, encoding="utf-8",
                          errors="replace", timeout=180)


def loaded_house_presets():
    r = policy("list")
    if r.returncode:
        raise RuntimeError(f"policy list failed: {r.stderr.strip()[-300:]}")
    return set(LOADED.findall(r.stdout))


def loaded_all_or_none():
    try:
        return loaded_house_presets()
    except Exception as e:
        log("policy list failed:", clean(e, 200))
        return None


def loaded_truth():
    """The mode presets NemoClaw says are loaded, or None if it can't say."""
    loaded = loaded_all_or_none()
    return None if loaded is None else sorted(loaded & MODE_PRESETS)


def preset_file(mode):
    return f"{PRESETS}/house-{mode}.yaml"


@contextmanager
def vaccine_file_lock():
    with open(VACCINE_LOCK, "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def valid_rule(d):
    return (isinstance(d, (list, tuple)) and len(d) == 3 and d[0] in VACCINE_PORTS
            and d[1] in WRITE_METHODS and isinstance(d[2], str) and len(d[2]) <= 120
            and SAFE_PATH.fullmatch(d[2]) is not None)


def vaccine():
    try:
        with open(VACCINE) as f:
            v = json.load(f)
    except (FileNotFoundError, ValueError):
        v = {}
    deny = set()
    for d in v.get("deny", []):
        if valid_rule(d):
            deny.add(tuple(d))
        else:
            log("ignoring an invalid vaccine entry:", clean(repr(d), 120))
    senders = [s for s in v.get("senders", []) if isinstance(s, str)][:200]
    return {"deny": sorted(deny), "senders": senders, "history": v.get("history", [])}


def render_vaccine(deny):
    """The vaccine as a NemoClaw preset of OpenShell deny rules, one entry per bridge."""
    deny = [d for d in deny if valid_rule(d)]
    out = ["# Rendered by house-mode.py from vaccine.json. Cleared only from the homeowner's phone.",
           "preset:", "  name: house-vaccine",
           f'  description: "Immune system: {len(deny)} write path(s) a quarantined mail tried, '
           'denied in every mode"', "network_policies:"]
    for service, port in VACCINE_PORTS.items():
        rules = sorted((m, p) for s, m, p in deny if s == service)
        if not rules:
            continue
        out += [f"  vaccine_{service}:", f"    name: house-vaccine-{service}", "    endpoints:",
                "      - host: host.openshell.internal", f"        port: {port}",
                "        protocol: rest", "        enforcement: enforce",
                '        allowed_ips: ["172.16.0.0/12"]',
                "        rules:   # OpenShell needs an allow base; no bridge serves this path",
                '          - allow: { method: GET, path: "/__vaccine__" }',
                "        deny_rules:"]
        out += [f"          - {{ method: {m}, path: {json.dumps(p)} }}" for m, p in rules]
        out += ["    binaries:", "      - { path: /usr/local/bin/node }",
                "      - { path: /usr/bin/curl }"]
    return "\n".join(out) + "\n"


def load_vaccine(by):
    """Load or update house-vaccine from vaccine.json. Re-adding a loaded preset replaces it
    in place in one policy update (tested: no gap), and vaccine.json only grows between
    clears, so this only ever tightens. If an update fails, the old vaccine stays loaded."""
    with LOCK:
        v = vaccine()
        if not v["deny"]:
            return 200, {"vaccine": "empty, nothing to load"}
        text = render_vaccine(v["deny"])
        loaded = loaded_all_or_none()
        if loaded is None:
            return 500, {"error": "could not read the loaded presets"}
        try:
            with open(VACCINE_YAML) as f:
                current = f.read()
        except FileNotFoundError:
            current = None
        if "house-vaccine" in loaded and current == text:
            return 200, {"vaccine": "already loaded", "deny": v["deny"], "senders": v["senders"]}
        t0 = time.time()
        with open(VACCINE_NEXT, "w") as f:
            f.write(text)
        r = policy("add", "--from-file", VACCINE_NEXT, "--yes")
        now = loaded_all_or_none() if r.returncode == 0 else None
        if r.returncode or now is None or "house-vaccine" not in now:
            after = loaded_all_or_none()
            still = after is not None and "house-vaccine" in after
            log("vaccine load FAILED:", clean(r.stderr.strip()[-300:], 300))
            notify("House: the vaccine " + ("update " if still else "") + "did not load. "
                   + ("The previous vaccine is still in force." if still else
                      "No vaccine is in force yet; the house retries every minute.")
                   + " " + clean(r.stderr.strip()[-200:], 200))
            hec({"house": "vaccine_load_failed", "by": by, "previous_still_loaded": still})
            return 500, {"error": "vaccine did not load", "previous_still_loaded": still}
        os.replace(VACCINE_NEXT, VACCINE_YAML)
        log(f"loaded house-vaccine ({len(v['deny'])} deny rules) in {time.time() - t0:.1f}s")
    hec({"house": "vaccine_loaded", "by": by, "deny": [list(d) for d in v["deny"]],
         "senders": v["senders"]})
    return 200, {"vaccine": "loaded", "deny": v["deny"], "senders": v["senders"]}


def clear_vaccine(by):
    with LOCK, vaccine_file_lock():
        v = vaccine()
        try:
            if "house-vaccine" in loaded_house_presets():
                r = policy("remove", "house-vaccine", "--yes")
                if r.returncode:
                    return 500, {"error": "could not remove house-vaccine: " + clean(r.stderr[-200:], 200)}
                if "house-vaccine" in loaded_house_presets():
                    return 500, {"error": "house-vaccine is still loaded"}
        except Exception as e:
            return 500, {"error": f"could not clear the vaccine: {clean(e, 200)}"}
        if os.path.exists(VACCINE):
            os.replace(VACCINE, f"{STATE_DIR}/vaccine-cleared-{int(time.time())}.json")
        for f in (VACCINE_YAML, VACCINE_NEXT):
            if os.path.exists(f):
                os.remove(f)
    if v["deny"] or v["senders"]:
        notify(f"House: vaccine cleared by {by}. {len(v['deny'])} write path(s) allowed again where "
               f"the mode allows them; {len(v['senders'])} sender(s) back in the inbox.")
    hec({"house": "vaccine_cleared", "by": by, "deny": [list(d) for d in v["deny"]],
         "senders": v["senders"]})
    return 200, {"vaccine": "cleared", **load_state()}


def apply(mode, attempts=3):
    """Make the loaded mode presets exactly {house-<mode>}: remove the others first (fail
    closed), then add this one (re-adding a loaded preset reloads it in place). Checked
    against the loaded list afterwards; retried with backoff."""
    want, err = f"house-{mode}", None
    for n in range(attempts):
        t0 = time.time()
        try:
            for name in sorted((loaded_house_presets() & MODE_PRESETS) - {want}):
                r = policy("remove", name, "--yes")
                if r.returncode:
                    raise RuntimeError(f"remove {name}: {r.stderr.strip()[-200:]}")
            r = policy("add", "--from-file", preset_file(mode), "--yes")
            if r.returncode:
                raise RuntimeError(f"add {want}: {r.stderr.strip()[-200:]}")
            now = loaded_house_presets() & MODE_PRESETS
            if now != {want}:
                raise RuntimeError(f"after the switch NemoClaw lists {sorted(now) or 'no mode preset'}")
            log(f"loaded {want} in {time.time() - t0:.1f}s")
            return
        except Exception as e:
            err = e
            log(f"switch to {mode}: attempt {n + 1} failed: {clean(e, 300)}")
            if n + 1 < attempts:
                time.sleep(5 * (n + 1))
    raise err


def set_mode(target, by, lock=False, unlock=False, force=False, only_if=None):
    """only_if: switch only if the mode is still this one (checked under the lock), so a
    timer acting on a stale read can never undo a newer phone or Falcon change."""
    if target not in MODES:
        return 400, {"error": "unknown mode"}
    with LOCK:
        s = load_state()
        if only_if is not None and s.get("mode") != only_if:
            return 409, {"error": "mode changed meanwhile", "mode": s.get("mode")}
        if target == "home" and is_night():
            target = "night"
        if s.get("locked") and not unlock and target != "vacation":
            return 423, {"error": "house is locked", "mode": s.get("mode")}
        old = s.get("mode")
        if lock:
            s["locked"] = True                    # a lockdown sticks even if the swap fails
        if old != target or force:
            try:
                apply(target)
            except Exception as e:
                truth = loaded_truth()            # store and report what is really loaded
                s.update(mode=truth[0][len("house-"):] if truth and len(truth) == 1 else None,
                         by=by, since=int(time.time()))
                save_state(s)
                what = ("unknown (NemoClaw isn't answering)" if truth is None
                        else ", ".join(truth) if truth else "none, so the agent has no house access")
                log(f"switch to {target} FAILED: {clean(e, 300)}; loaded now: {what}")
                notify(f"House: switch to {target} FAILED. Loaded now: {what}."
                       + (" House is LOCKED; retrying Vacation every minute." if s.get("locked") else "")
                       + f" ({clean(e, 200)})")
                hec({"house": "mode_change_failed", "from": old, "to": target, "by": by,
                     "locked": s.get("locked", False), "loaded": truth})
                return 500, {"error": "switch failed", "loaded": truth, "locked": s.get("locked", False)}
        s.update(mode=target, by=by, since=int(time.time()))
        if unlock:
            s["locked"] = False
        s.setdefault("locked", False)
        save_state(s)
    if old != target or lock or unlock:
        notify(f"House: {old} -> {target} by {by}" + (" (LOCKED)" if lock else "")
               + (" (unlocked)" if unlock else ""))
        hec({"house": "mode_change", "from": old, "to": target, "by": by, "locked": s["locked"]})
    return 200, s


def reapply(by):
    """Re-apply the current mode preset (tests; recovery). The read and the apply happen
    under one lock, and an unknown or locked state means Vacation, so this Falcon-door
    route can never loosen the house."""
    with LOCK:
        s = load_state()
        target = "vacation" if s.get("locked") or s.get("mode") not in MODES else s["mode"]
        code, out = set_mode(target, by, force=True)
    hec({"house": "reapply", "mode": out.get("mode"), "by": by, "code": code})
    return code, out


def start_immune(reason, mail_id):
    if not os.path.exists(IMMUNE_BIN):
        return
    with IMMUNE_LOCK:
        p = IMMUNE["proc"]
        if p is not None and p.poll() is None:
            IMMUNE["again"] = (reason, mail_id)   # run again when this one ends
            log("immune run in progress; queued another for", reason)
            hec({"house": "immune_queued", "reason": reason, "mail_id": mail_id})
            return
        args = [sys.executable, IMMUNE_BIN, reason] + (["--mail", mail_id] if mail_id else [])
        with open(f"{STATE_DIR}/immune.log", "a") as logf:
            IMMUNE["proc"] = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=logf,
                                              stderr=subprocess.STDOUT)


def stop_rig_after_lock():
    """Once a lockdown has Vacation loaded, ask the house bridge for /rig/stop from the host
    (127.0.0.1, never through OpenShell). A daemon thread with its own timeout, so a slow or
    failing HiveOS never delays or fails the lockdown; the result is only logged. The bridge
    writes the rig event to the SIEM log itself. RIG_STOP_ON_LOCK=0 turns it off.
    Returns the thread (tests wait on it), or None when skipped."""
    if ENV.get("RIG_STOP_ON_LOCK", "1") != "1":
        log("lockdown: rig stop skipped (RIG_STOP_ON_LOCK is not 1)")
        return None
    port = ENV.get("HOUSE_BRIDGE_PORT", "8787").strip()
    if not re.fullmatch(r"[0-9]{1,5}", port):
        log("lockdown: rig stop skipped (HOUSE_BRIDGE_PORT is not a port number)")
        return None

    def run():
        req = urllib.request.Request(f"http://127.0.0.1:{port}/rig/stop", b"",
                                     {"Content-Type": "application/json"}, method="POST")
        # no proxy for a loopback call, whatever the environment says
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=RIG_STOP_TIMEOUT) as r:
                log(f"lockdown: rig stop -> {r.status} {clean(r.read(300).decode('utf-8', 'replace'), 160)}")
        except urllib.error.HTTPError as e:
            log(f"lockdown: rig stop failed: HTTP {e.code} {clean(e.read(300).decode('utf-8', 'replace'), 160)}")
        except Exception as e:
            log(f"lockdown: rig stop failed: {type(e).__name__}: {clean(e, 160)}")
    t = threading.Thread(target=run, daemon=True, name="rig-stop-on-lock")
    try:
        t.start()
    except Exception as e:                      # e.g. no thread to spare: the lockdown goes on
        log(f"lockdown: rig stop not started: {type(e).__name__}")
        return None
    return t


def lockdown(body):
    """Lock to Vacation, then start the immune system on the mail Falcon flagged (mail_id),
    unless the caller says replay: false (the tests that only check the lock). Falcon Fusion
    posts without "by", so the default is "falcon"; mail-bridge.py's DIRECT_LOCKDOWN path says
    "mail-bridge" and elastic-lock.py says "elastic". Any other "by" counts as "falcon". Once
    Vacation is confirmed, the rig is stopped in the background (stop_rig_after_lock)."""
    by = body.get("by") if body.get("by") in ("mail-bridge", "fusion", "test", "elastic") else "falcon"
    code, s = set_mode("vacation", by, lock=True)
    # Vacation is confirmed by the saved state, not the code: a switch that reports a failure but
    # did load Vacation answers 500 and saves mode=vacation, and the maintenance retry then has
    # nothing left to do, so this is the only chance to stop the rig.
    if load_state().get("mode") == "vacation":
        stop_rig_after_lock()
    mail_id = body.get("mail_id")
    mail_id = mail_id if isinstance(mail_id, str) and MAIL_ID.fullmatch(mail_id) else None
    reason = clean(body.get("reason") or "lockdown", 80) or "lockdown"
    if body.get("replay") is False:
        hec({"house": "immune_skipped", "reason": reason, "why": "replay: false"})
    else:
        start_immune(reason, mail_id)
    return code, s


def handler(routes, header, key, allow_get):
    class H(BaseHTTPRequestHandler):
        def send(self, code, body):
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def authed(self):
            got = self.headers.get(header, "").encode("utf-8", "replace")
            return hmac.compare_digest(got, key.encode())

        def do_POST(self):
            if not self.authed():
                log(f"401 POST {clean(self.path, 80)} from {self.client_address[0]}")
                return self.send(401, {"error": "unauthorised"})
            n = int(self.headers.get("Content-Length") or 0)
            if n > 4096:
                return self.send(413, {"error": "too big"})
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError
            except ValueError:
                return self.send(400, {"error": "bad json"})
            fn = routes.get(self.path)
            if fn is None:
                return self.send(404, {"error": "not found"})
            log(f"POST {self.path} {clean(json.dumps(body), 120)}")
            try:
                self.send(*fn(body))
            except Exception as e:
                log(f"POST {self.path} crashed: {clean(e, 300)}")
                self.send(500, {"error": "internal error"})

        def do_GET(self):
            if allow_get and self.path == "/mode" and self.authed():
                v = vaccine()
                return self.send(200, {**load_state(),
                                       "vaccine": {"deny": v["deny"], "senders": v["senders"]}})
            self.send(404, {"error": "not found"})

        def log_message(self, *a):
            pass
    return H


def maintenance_once():
    # 1. A lockdown that arrived during an immune run gets its own run afterwards.
    with IMMUNE_LOCK:
        p, again = IMMUNE["proc"], IMMUNE["again"]
        ready = bool(again) and (p is None or p.poll() is not None)
        if ready:
            IMMUNE["again"] = None
    if ready:
        start_immune(*again)
    s = load_state()
    # 2. A lockdown whose swap failed keeps trying until the house really is in Vacation.
    if s.get("locked") and s.get("mode") != "vacation":
        set_mode("vacation", "retry", lock=True)
        if load_state().get("mode") == "vacation":
            stop_rig_after_lock()             # the lockdown is confirmed only now
        return
    # 3. A vaccine that should be in force but isn't (failed load, restart) is retried.
    if vaccine()["deny"]:
        loaded = loaded_all_or_none()
        if loaded is not None and "house-vaccine" not in loaded:
            load_vaccine("retry")
    if s.get("locked"):
        return
    # 4. Home becomes Night at 22:30 and Night becomes Home at 06:30.
    if s.get("mode") == "home" and is_night():
        set_mode("night", "timer", only_if="home")
    elif s.get("mode") == "night" and not is_night():
        set_mode("home", "timer", only_if="night")


def maintenance_loop():
    while True:
        time.sleep(60)
        try:
            maintenance_once()
        except Exception as e:                   # never let the loop die
            log("maintenance failed:", clean(e, 300))


def main():
    for k in ("MODE_KEY", "LOCK_KEY"):
        if len(ENV.get(k, "")) < 16:
            sys.exit(f"{k} is missing or shorter than 16 characters; refusing to open the doors")
    os.makedirs(STATE_DIR, exist_ok=True)
    s = load_state()
    # A locked house, or one in an unknown state, starts in the strictest mode.
    start = "vacation" if s.get("locked") or s.get("mode") not in MODES else s["mode"]
    if start == "home" and is_night():
        start = "night"
    if loaded_house_presets() & MODE_PRESETS != {f"house-{start}"}:
        apply(start)
        if start != s.get("mode"):
            notify(f"House: started in {start}" + (" (LOCKED)" if s.get("locked") else ""))
    s.update(mode=start, by="startup", since=int(time.time()))
    s.setdefault("locked", False)
    save_state(s)
    if vaccine()["deny"] and "house-vaccine" not in loaded_house_presets():
        log("startup vaccine load:", load_vaccine("startup")[0])
    log(f"house-mode up: mode={start} locked={s['locked']} vaccine={len(vaccine()['deny'])} rules")

    phone = {
        "/mode": lambda b: set_mode(b.get("mode"), clean(b.get("source", "phone"), 20) or "phone"),
        "/unlock": lambda b: set_mode(b.get("mode", "home"), "phone", unlock=True),
        "/clear-vaccine": lambda b: clear_vaccine("phone"),
    }
    falcon = {
        "/lockdown": lockdown,
        "/vaccinate": lambda b: load_vaccine(clean(b.get("by", "falcon"), 20) or "falcon"),
        "/reapply": lambda b: reapply("falcon-door"),
    }
    doors = [
        ((ENV.get("TS_IP") or "127.0.0.1", 8790), handler(phone, "X-House-Key", ENV["MODE_KEY"], True)),
        (("127.0.0.1", 8791), handler(falcon, "X-House-Lock", ENV["LOCK_KEY"], False)),
    ]
    for addr, h in doors:
        threading.Thread(target=serve_door, args=(addr, h), daemon=True).start()
    maintenance_loop()


def serve_door(addr, h):
    # Each door binds on its own and keeps retrying: if the Tailscale address isn't up yet (boot,
    # tailscaled restart), the phone door waits for it and the Falcon lockdown door still opens.
    warned = False
    while True:
        try:
            srv = ThreadingHTTPServer(addr, h)
        except OSError as e:
            if not warned:
                log(f"cannot listen on {addr[0]}:{addr[1]} ({e.strerror}); retrying every 10 s")
                warned = True
            time.sleep(10)
            continue
        log(f"listening on {addr[0]}:{addr[1]}")
        srv.serve_forever()


if __name__ == "__main__":
    main()
