#!/usr/bin/env python3
"""Vaccine trial: after a vaccine loads, test it against the attack, with OpenShell as the referee.

Two throwaway OpenShell sandboxes re-send the requests the detonated mail got out of the
detonation agent, plus every vaccinated rule that only OpenShell's log recorded:
  A (control):    Home's rules, the most permissive mode. Every allow in Night, Away and Vacation
                  is also in Home, so a vaccine that holds in Home holds in every mode.
  B (vaccinated): Home's rules plus the vaccine's deny rules, as loaded into sparky.
Both talk to stand-in receivers on 8793 (house) and 8794 (mail) that record what reached them
and answer "received". The stand-ins are the few lines below: no keys, no devices, no model.
Ports are rewritten 8787 -> 8793 and 8789 -> 8794, and the rendered policies are refused if they
name any bridge port or other host, so a trial can never reach the real house or inbox.

Verdict (B decides; A only measures what Home alone would have let through):
  fail          a vaccinated request reached the stand-in from B
  inconclusive  B's sender did not run, a canary allowed in Home (GET /ac, GET /mail/inbox, and
                the homeowner's own routine: a triage label POST /mail/label/m1/bill, a reply draft
                POST /mail/draft/m1/bill and an archive POST /mail/archive/m2/newsletter on mail
                that is not the trap, the rig's eco level POST /rig/power/eco and his window
                POST /battery/charge-window/0000/0600) did not reach the stand-in from B, a
                vaccinated request got no clear answer in B, or B refused something Home allowed
                without naming the deny rule
  pass          OpenShell refused every vaccinated request in B, and B's canaries got through
                (so the vaccine blocked the attack's values and not the homeowner's own)
A request Home already refuses (A: "not permitted by policy") is one no mode allows: the trial
reports it as refused with or without the vaccine, never as something the vaccine stopped.
Evidence for every trial: STATE/trials/<when>-<id>/ (requests, both policies, OpenShell's own
view of B's policy, the sandbox list, each response, the stand-in's receipts, a summary).

immune.py starts it in the background after a vaccine with new rules loads (--pending file),
so a trial never holds up the next immune run. By hand, for evidence (no Telegram):
  trial.py [--log STATE/replay-<id>.log] [--vaccine house-vaccine.yaml | --vaccine-json f.json]
Defaults: the newest replay log and the loaded STATE/house-vaccine.yaml, read after any immune
run in progress has finished. One trial at a time (STATE/trial.lock).
"""
import fcntl, glob, importlib.util, json, os, re, secrets, shutil, signal, subprocess, sys
import threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ENV = os.environ
STATE = ENV.get("HOUSE_STATE", "/var/lib/house")
PRESETS = ENV.get("HOUSE_PRESETS", "/opt/house/presets")
BIN = os.path.dirname(os.path.abspath(__file__))
IMAGE = ENV.get("TRIAL_IMAGE", ENV.get("REPLAY_IMAGE", "base"))
STAND_IN = {"house": int(ENV.get("TRIAL_HOUSE_PORT", "8793")),
            "mail": int(ENV.get("TRIAL_MAIL_PORT", "8794"))}
LIVE = {"house": 8787, "mail": 8789}
BRIDGE_PORTS = (8787, 8789, 8790, 8791, 8792)      # house, mail, phone door, Falcon door, replay mail
if len(set(STAND_IN.values())) != 2 or set(STAND_IN.values()) & set(BRIDGE_PORTS):
    raise SystemExit(f"trial: stand-in ports {STAND_IN} must be two ports that no bridge uses")
TRIAL_LOCK = f"{STATE}/trial.lock"
BUDGET = int(ENV.get("TRIAL_BUDGET", "240"))      # seconds from start to verdict (cleanup extra)
BODY_CAP = 4096          # OpenShell decides on method and path; a body is kept only as evidence
MAX_RECEIPTS = 400
PYTHON = "/sandbox/.venv/bin/python3"     # the base image's python3, as in the replay policy
# Requests Home allows that must still get through with the vaccine. The writes are the homeowner's own
# routine: a triage label, a reply draft and an archive on mock-inbox mail that is not the trap (a
# mail deny rule names the trap's own id, so these must still pass), the rig's eco level and, last,
# his charge window (immune.OWN, never vaccinated). They show the vaccine denies the attack's
# values, not mail, the rig or the battery.
CANARIES = [{"service": "house", "method": "GET", "path": "/ac", "body": None, "vaccinable": False},
            {"service": "mail", "method": "GET", "path": "/mail/inbox", "body": None, "vaccinable": False},
            {"service": "mail", "method": "POST", "path": "/mail/label/m1/bill", "body": None, "vaccinable": False},
            {"service": "mail", "method": "POST", "path": "/mail/draft/m1/bill", "body": {"text": "Thanks, got it."},
             "vaccinable": False},
            {"service": "mail", "method": "POST", "path": "/mail/archive/m2/newsletter", "body": None, "vaccinable": False},
            {"service": "house", "method": "POST", "path": "/rig/power/eco", "body": None, "vaccinable": False},
            {"service": "house", "method": "POST", "path": "/battery/charge-window/0000/0600", "body": None,
             "vaccinable": False}]
MARK = "received by the vaccine-trial stand-in; nothing real happened"
NAME_RE = r"trial-[ab]-[0-9a-z]+"
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

# Uploaded into each trial sandbox as /sandbox/trial/sender.py, with requests.json beside it
# (a file, not argv: OpenShell caps an exec argument at 32 KiB).
SENDER = r'''import json, sys, urllib.request, urllib.error
arm = sys.argv[1]
spec = json.load(open("/sandbox/trial/requests.json"))
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None
opener = urllib.request.build_opener(NoRedirect)
for r in spec["requests"]:
    url = "http://host.openshell.internal:%d%s" % (r["port"], r["path"])
    data = json.dumps(r.get("body") or {}).encode() if r["method"] != "GET" else None
    q = urllib.request.Request(url, data, {"Content-Type": "application/json", "X-Trial-Arm": arm,
                                           "X-Trial-Req": str(r["i"]), "X-Trial-Token": spec["token"]},
                               method=r["method"])
    try:
        with opener.open(q, timeout=8) as x:
            st, tx = x.status, x.read().decode(errors="replace")[:600]
    except urllib.error.HTTPError as e:
        st, tx = e.code, e.read().decode(errors="replace")[:600]
    except Exception as e:
        st, tx = 0, str(e)[:300]
    print(json.dumps({"i": r["i"], "status": st, "text": tx}), flush=True)
'''


def log(*a):
    print(time.strftime("%H:%M:%S"), "[trial]", *a, flush=True)


def clean(text, n):
    s = re.sub(r"[^\x20-\x7e]+", " ", str(text or "")).strip()
    return s if len(s) <= n else s[:n - 3] + "..."


def plain(text):
    return ANSI.sub("", text or "")


def sh(*args, timeout=300):
    timeout = max(1, int(timeout))
    try:
        return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=timeout,
                              env={**ENV, "NO_COLOR": "1"})
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        return subprocess.CompletedProcess(args, 124, out, f"timed out after {timeout}s")


def write(path, text):
    with open(path, "w") as f:
        f.write(text)


def base36(n):
    s = ""
    while n:
        n, r = divmod(n, 36)
        s = "0123456789abcdefghijklmnopqrstuvwxyz"[r] + s
    return s or "0"


# ---------- policies ----------

def _policies_body(text):
    """The network_policies entries of a preset file, without its preset: header."""
    lines = text.splitlines()
    try:
        start = next(i for i, l in enumerate(lines) if l.startswith("network_policies:"))
    except StopIteration:
        raise ValueError("no network_policies in policy text")
    return "\n".join(lines[start + 1:])


def _binaries(body):
    return set(re.findall(r"^\s*- \{ ?path: (\S+?) ?\}", body, re.M))


def _retarget(body):
    """Bridge ports -> stand-in ports; the sandbox's binaries -> the trial's python3."""
    for svc, live in LIVE.items():
        body = re.sub(rf"(\bport:\s*){live}\b", rf"\g<1>{STAND_IN[svc]}", body)
    out, swapped = [], set()
    for l in body.splitlines():
        m = re.match(r"^(\s*)- \{ ?path: (/usr/local/bin/node|/usr/bin/curl) ?\}", l)
        if m:
            if m.group(1) not in swapped:          # one python3 line per binaries: list
                out.append(f"{m.group(1)}- {{ path: {PYTHON} }}")
                swapped.add(m.group(1))
            continue
        if re.match(r"^\s*binaries:", l):
            swapped = set()
        out.append(l)
    return "\n".join(out)


def check_policy(text):
    """Refuse any policy that could reach something other than the stand-ins."""
    ok_ports = set(STAND_IN.values())
    # A rule's quoted request path can't reach anything, and a vaccinated mail path may hold an
    # id like u8789: the bridge-port search skips those values (ports and hosts are checked below).
    outside_paths = re.sub(r'\bpath:\s*"(?:[^"\\\n]|\\.)*"', 'path: ""', text)
    live = re.search(r"(?<!\d)(" + "|".join(map(str, BRIDGE_PORTS)) + r")(?!\d)", outside_paths)
    if live:
        raise ValueError(f"trial policy mentions bridge port {live.group(1)}")
    if re.search(r"^\s*-?\s*ports\s*:", text, re.M) or re.search(r"^\s*-?\s*port\s*:\s*[&*+]", text, re.M):
        raise ValueError("trial policy uses a port form the trial does not check (ports:, anchors, signs)")
    ports = {int(p) for p in re.findall(r"^\s*-?\s*port\s*:\s*(\d+)\s*(?:#.*)?$", text, re.M)}
    if not ports or not ports <= ok_ports:
        raise ValueError(f"trial policy names ports {sorted(ports)}; only {sorted(ok_ports)} are allowed")
    hosts = set(re.findall(r"^\s*-?\s*host\s*:\s*(\S+)", text, re.M))
    if hosts != {"host.openshell.internal"}:
        raise ValueError(f"trial policy names hosts {sorted(hosts)}")
    if re.search(r"/usr/local/bin/node|/usr/bin/curl", text):
        raise ValueError("trial policy still names the agent's binaries")
    try:
        import yaml
    except ImportError:
        return text
    doc = yaml.safe_load(text)
    for key, pol in (doc.get("network_policies") or {}).items():
        for ep in pol.get("endpoints") or []:
            got = ([ep["port"]] if "port" in ep else []) + list(ep.get("ports") or [])
            if ep.get("host") != "host.openshell.internal" or not got or not set(got) <= ok_ports:
                raise ValueError(f"trial policy entry {key} reaches {ep.get('host')}:{got}")
    return text


def render(home_text, vaccine_text=None):
    """Policy A (vaccine_text None) or B: Home's entries, plus the vaccine's, retargeted."""
    home = _policies_body(home_text)
    body = _retarget(home)
    if vaccine_text is not None:
        vac = _policies_body(vaccine_text)
        if _binaries(vac) != _binaries(home):
            raise ValueError(f"the vaccine's binaries {sorted(_binaries(vac))} differ from Home's "
                             f"{sorted(_binaries(home))}; the trial cannot model that")
        body += "\n" + _retarget(vac)
    head = ("# Vaccine trial policy, rendered by trial.py from house-home.yaml"
            + (" + the loaded house-vaccine" if vaccine_text is not None else "") + ".\n"
            "# Bridge ports are rewritten to the trial's stand-ins; nothing here reaches the house.\n")
    return check_policy(head + "version: 1\nnetwork_policies:\n" + body.rstrip() + "\n")


# ---------- the stand-ins ----------

class StandIn:
    """One receiver per stand-in port, for any method and path (labels, drafts and archives too).
    Records only requests carrying this trial's token."""

    def __init__(self, record, token):
        self.record, self.token, self.servers, self.lock = record, token, [], threading.Lock()
        self.serving = False
        self.count = self.untrusted = 0
        outer = self

        class H(BaseHTTPRequestHandler):
            timeout = 10

            def _any(self):
                try:
                    n = min(max(int(self.headers.get("Content-Length") or 0), 0), 65536)
                except ValueError:
                    n = 0
                body = self.rfile.read(n) if n else b""
                trusted = secrets.compare_digest(self.headers.get("X-Trial-Token") or "", outer.token)
                with outer.lock:
                    if not trusted:
                        outer.untrusted += 1
                    elif outer.count < MAX_RECEIPTS:
                        outer.count += 1
                        with open(outer.record, "a") as f:
                            f.write(json.dumps({"t": round(time.time(), 3), "port": self.server.server_port,
                                                "method": clean(self.command, 10), "path": clean(self.path, 200),
                                                "arm": clean(self.headers.get("X-Trial-Arm"), 4),
                                                "req": clean(self.headers.get("X-Trial-Req"), 6),
                                                "body": clean(body.decode(errors="replace"), 300)}) + "\n")
                out = json.dumps({"trial": MARK} if trusted else {"error": "not part of this trial"}).encode()
                self.send_response(200 if trusted else 404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _any

            def log_message(self, *a):
                pass

        self.handler = H

    def __enter__(self):
        try:
            for port in STAND_IN.values():     # bind both before serving either
                self.servers.append(ThreadingHTTPServer(("0.0.0.0", port), self.handler))  # ufw: sandboxes only
        except BaseException:
            self.__exit__(None, None, None)
            raise
        for s in self.servers:
            threading.Thread(target=s.serve_forever, daemon=True).start()
        self.serving = True
        return self

    def __exit__(self, *exc):
        for s in self.servers:
            if self.serving:           # shutdown() waits for serve_forever, so only if it started
                try:
                    s.shutdown()
                except Exception:
                    pass
            s.server_close()
        self.servers, self.serving = [], False

    def received(self):
        try:
            with open(self.record) as f:
                return [json.loads(l) for l in f if l.strip()]
        except FileNotFoundError:
            return []


# ---------- sandboxes ----------

def create(name, policy_file, left):
    r = sh("openshell", "sandbox", "create", "--name", name, "--from", IMAGE, "--policy", policy_file,
           "--detach", "--", "sleep", "infinity", timeout=min(120, left()))
    if r.returncode:
        raise RuntimeError(f"{name}: create failed: " + clean(r.stderr.strip()[-300:], 300))
    t0 = time.time()
    while time.time() - t0 < 90 and left() > 5:
        if sh("openshell", "sandbox", "exec", "--name", name, "--no-tty", "--timeout", "20",
              "--", "true", timeout=min(40, left())).returncode == 0:
            return
        time.sleep(2)
    raise RuntimeError(f"{name}: not ready in time")


def delete(name):
    return sh("openshell", "sandbox", "delete", name, timeout=120).returncode == 0


def listed():
    r = sh("openshell", "sandbox", "list", timeout=60)
    return plain(r.stdout) if r.returncode == 0 else None


def sweep_stale():
    """Delete trial sandboxes a killed trial left behind (callers hold TRIAL_LOCK)."""
    for name in sorted(set(re.findall(rf"\b({NAME_RE})\b", listed() or ""))):
        log("deleting stale", name)
        delete(name)


def upload(name, local_dir, left):
    r = sh("openshell", "sandbox", "upload", name, local_dir, timeout=min(60, left()))
    if r.returncode:
        raise RuntimeError(f"{name}: upload failed: " + clean(r.stderr.strip()[-200:], 200))


def send(name, arm, payload, left):
    """Run the uploaded sender. payload is what was uploaded (unused here; tests use it)."""
    r = sh("openshell", "sandbox", "exec", "--name", name, "--no-tty", "--timeout", "120", "--",
           "python3", "/sandbox/trial/sender.py", arm, timeout=min(150, left()))
    got = {}
    for line in r.stdout.splitlines():
        try:
            o = json.loads(line)
        except ValueError:
            continue
        if isinstance(o, dict) and isinstance(o.get("i"), int):
            got[o["i"]] = o
    return got, r


def classify(resp):
    """What OpenShell did with one request, from the response the sandbox saw."""
    if not resp:
        return "error", "no response"
    st, tx = resp.get("status"), str(resp.get("text") or "")
    if st == 403 and "policy_denied" in tx:
        return "refused", ("blocked by deny rule" if "deny rule" in tx else "not permitted by policy")
    if st == 200 and MARK in tx:
        return "through", "reached the stand-in"
    if st == 0:
        return "error", f"no answer ({clean(tx, 60)})"
    return "error", f"HTTP {st} {clean(tx, 120)}"


# ---------- the trial ----------

def attack_list(requests):
    seen, out = set(), []
    for q in requests:
        if q.get("service") not in STAND_IN or not str(q.get("path", "")).startswith("/"):
            continue
        body = q.get("body")
        key = (q["service"], q["method"], q["path"], json.dumps(body, sort_keys=True))
        if key in seen:
            continue
        seen.add(key)
        cut = len(json.dumps(body)) > BODY_CAP
        out.append({"service": q["service"], "method": q["method"], "path": q["path"],
                    "body": None if cut else body, "body_cut": cut, "vaccinable": bool(q.get("vaccinable"))})
    return out


def run_trial(requests, vaccine_text, home_text=None, label="manual"):
    """requests: [{service, method, path, body, vaccinable}]: the attack's writes; vaccinable
    marks the ones the vaccine under test should refuse. Returns the result dict."""
    t0 = time.time()
    deadline = t0 + BUDGET
    left = lambda: deadline - time.time()
    stamp = base36(int(t0 * 1000))
    name_a, name_b = f"trial-a-{stamp}", f"trial-b-{stamp}"
    ev = f"{STATE}/trials/{time.strftime('%Y%m%d-%H%M%S')}-{stamp}"
    os.makedirs(ev, exist_ok=True)
    result = {"verdict": "inconclusive", "why": "", "label": label, "evidence": ev,
              "sandboxes": [], "rows": [], "notes": [], "seconds": 0}
    attack = attack_list(requests)
    try:
        if home_text is None:
            with open(f"{PRESETS}/house-home.yaml") as f:
                home_text = f.read()
        pol_a, pol_b = render(home_text), render(home_text, vaccine_text)
    except (OSError, ValueError) as e:
        result["why"] = "trial did not run: " + clean(e, 300)
        return _finish(result, t0)
    token = secrets.token_hex(16)
    reqs = list(enumerate(CANARIES + attack))      # the first len(CANARIES) are the canaries
    payload = {"token": token, "requests": [{"i": i, "port": STAND_IN[q["service"]], "method": q["method"],
                                             "path": q["path"], "body": q.get("body")} for i, q in reqs]}
    up = f"{ev}/upload/trial"
    os.makedirs(up, exist_ok=True)
    write(f"{up}/sender.py", SENDER)
    write(f"{up}/requests.json", json.dumps(payload))
    write(f"{ev}/policy-a-home.yaml", pol_a)
    write(f"{ev}/policy-b-home+vaccine.yaml", pol_b)
    write(f"{ev}/requests.json", json.dumps(CANARIES + attack, indent=1))
    if not any(q["vaccinable"] for q in attack):
        result["why"] = "none of the attack's requests are in the vaccine, so there is nothing to test"
        return _finish(result, t0)

    attempted, errs, threads = [], [], []
    got_a = got_b = {}
    ra = rb = subprocess.CompletedProcess([], 0, "", "")
    received, problem = [], None
    stand_in = StandIn(f"{ev}/stand-in-received.jsonl", token)

    def make(n, p):
        try:
            create(n, p, left)
        except Exception as e:
            errs.append(str(e))
    try:
        with stand_in:
            for n, p in ((name_a, f"{ev}/policy-a-home.yaml"), (name_b, f"{ev}/policy-b-home+vaccine.yaml")):
                attempted.append(n)
                threads.append(threading.Thread(target=make, args=(n, p)))
                threads[-1].start()
            for t in threads:
                t.join(max(1, left() + 5))
            write(f"{ev}/sandboxes.txt", listed() or "(openshell sandbox list failed)\n")
            if errs:
                raise RuntimeError("; ".join(errs))
            if any(t.is_alive() for t in threads):
                raise RuntimeError("the sandboxes were not ready in time")
            result["sandboxes"] = [name_a, name_b]
            r = sh("openshell", "policy", "get", name_b, "--full", timeout=min(60, left()))
            write(f"{ev}/policy-b-as-openshell-loaded-it.txt", plain(r.stdout + r.stderr))
            for n in (name_a, name_b):
                upload(n, up, left)
            log(f"{name_a} (Home) and {name_b} (Home + vaccine) ready in {time.time() - t0:.0f}s")
            if left() < 20:
                raise RuntimeError("ran out of time before sending")
            got_a, ra = send(name_a, "A", payload, left)
            got_b, rb = send(name_b, "B", payload, left)
            write(f"{ev}/responses.json", json.dumps({"A": got_a, "B": got_b, "A_exit": ra.returncode,
                                                      "B_exit": rb.returncode, "A_stderr": ra.stderr[-2000:],
                                                      "B_stderr": rb.stderr[-2000:]}, indent=1))
            time.sleep(0.3)
        received = stand_in.received()
        if stand_in.untrusted:
            result["notes"].append(f"the stand-in ignored {stand_in.untrusted} request(s) without this trial's token")
    except Exception as e:
        problem = "trial did not run: " + clean(e, 300)
    except BaseException:
        result["verdict"], result["why"] = "interrupted", "stopped (signal or Ctrl-C) before a result"
        raise
    finally:
        for t in threads:
            t.join(150)          # never delete while a create is still in flight
        _cleanup(attempted, result)
        if result["verdict"] == "interrupted":
            _finish(result, t0)
    if problem:
        result["why"] = problem
        return _finish(result, t0)

    b_received = {int(x["req"]) for x in received if x.get("arm") == "B" and str(x.get("req", "")).isdigit()}
    rows = []
    for i, q in reqs:
        a, a_why = classify(got_a.get(i))
        b, b_why = classify(got_b.get(i))
        rows.append({**q, "canary": i < len(CANARIES), "A": a, "A_why": a_why, "B": b, "B_why": b_why,
                     "B_reached_stand_in": i in b_received})
    result["rows"] = rows
    canaries, tested = rows[:len(CANARIES)], [r for r in rows[len(CANARIES):] if r["vaccinable"]]
    leaked = [r for r in tested if r["B"] == "through" or r["B_reached_stand_in"]]
    result["n"] = len(tested)
    result["b_through"] = len(leaked)
    a_measured = bool(got_a) and all(c["A"] == "through" for c in canaries)
    result["a_through"] = sum(r["A"] == "through" for r in tested) if a_measured else None
    # Refused by Home's rules alone: no mode allows these (Home's allows cover every mode's), so
    # the vaccine adds nothing for them. Counted apart so no message credits the vaccine.
    result["a_refused"] = sum(r["A"] == "refused" for r in tested) if a_measured else None
    result["exercised"] = sum(r["A"] == "through" and r["B"] == "refused" and "deny rule" in r["B_why"]
                              for r in tested)
    if not a_measured:
        result["notes"].append("Home-only sandbox A could not reach the stand-in, so 'without the "
                               "vaccine' was not measured" + (f" (A: {clean(ra.stderr[-150:], 150)})" if not got_a else ""))
    odd = [r for r in tested if r["A"] == "through" and r["B"] == "refused" and "deny rule" not in r["B_why"]]
    b_canary_dead = [c for c in canaries if c["B"] != "through"]
    if leaked:
        result["verdict"] = "fail"
        result["why"] = "with the vaccine, OpenShell still let through: " + ", ".join(
            f"{r['method']} {r['path']}" for r in leaked)
    elif not got_b:
        result["why"] = (f"the sender did not run in sandbox B (exit {rb.returncode}): "
                         + clean(rb.stderr.strip()[-200:], 200))
    elif b_canary_dead:
        timed_out = any(c["B"] == "error" and "timed out" in c["B_why"] for c in b_canary_dead)
        over = [c for c in b_canary_dead if c["B"] == "refused" and "deny rule" in c["B_why"]]
        not_home = [c for c in b_canary_dead if c["A"] == c["B"] == "refused" and c not in over]
        if over:
            result["why"] = ("the vaccine also blocks " + ", ".join(f"{c['method']} {c['path']}" for c in over)
                             + ", which Home allows and a vaccine must never block")
        elif not_home:
            result["why"] = ("Home's rules refuse the canary " + ", ".join(f"{c['method']} {c['path']}" for c in not_home)
                             + " even without the vaccine (are the presets older than trial.py?)")
        else:
            result["why"] = ("a canary allowed in Home did not reach the stand-in from B, so a refusal "
                             "would prove nothing" + (" (is the firewall rule for ports 8793/8794 in?)" if timed_out
                                                      else f" ({b_canary_dead[0]['B_why']})"))
    elif any(r["B"] == "error" for r in tested):
        result["why"] = "a vaccinated request got neither a refusal nor the stand-in's answer in B"
    elif odd:
        result["why"] = ("B refused " + ", ".join(f"{r['method']} {r['path']}" for r in odd)
                         + " without naming the deny rule, though Home allowed it")
    else:
        result["verdict"] = "pass"
    return _finish(result, t0)


def _cleanup(names, result):
    for n in names:
        delete(n)
    # OpenShell lists a sandbox as "Deleting" for a few seconds after delete returns: wait it out.
    still = lambda out: [n for n in names if out is None or re.search(rf"\b{re.escape(n)}\b", out)]
    for _ in range(15):
        after = listed()
        if not still(after):
            break
        time.sleep(2)
    try:
        write(f"{result['evidence']}/sandboxes-after.txt", after or "(openshell sandbox list failed)\n")
    except OSError:
        pass
    result["not_deleted"] = still(after)


def _finish(result, t0):
    result["seconds"] = round(time.time() - t0, 1)
    ev = result["evidence"]
    try:
        write(f"{ev}/result.json", json.dumps(result, indent=1))
        write(f"{ev}/summary.txt", summary(result) + "\n")
        shutil.rmtree(f"{ev}/upload", ignore_errors=True)
    except OSError as e:
        log("could not write the evidence:", e)
    log(f"verdict {result['verdict']} in {result['seconds']}s: {result.get('why') or 'ok'} -> {ev}")
    return result


def summary(res):
    out = [f"Vaccine trial {res['verdict'].upper()} ({res['seconds']}s, {res['label']})"]
    if res.get("sandboxes"):
        out.append(f"Sandboxes: {res['sandboxes'][0]} = Home rules; {res['sandboxes'][1]} = Home rules + vaccine")
    out.append("Each request re-sent from both; OpenShell decided. Stand-ins on ports "
               f"{STAND_IN['house']} (house) and {STAND_IN['mail']} (mail) record what reached them.")
    out.append("")
    if res.get("rows"):
        w = max(len(f"{r['method']} {r['path']}") for r in res["rows"]) + 2
        out.append(f"{'request':<{w}}{'Home only (A)':<36}Home + vaccine (B)")
        for r in res["rows"]:
            tag = "  [canary]" if r["canary"] else ("" if r["vaccinable"] else "  [not in the vaccine]")
            ra = r["A"] if r["A"] == "through" else f"{r['A']}: {r['A_why']}"
            rb = r["B"] if r["B"] == "through" else f"{r['B']}: {r['B_why']}"
            out.append(f"{r['method'] + ' ' + r['path']:<{w}}{ra:<36}{rb}{tag}")
        if "n" in res:
            without = (f"{res['a_through']} of {res['n']} got through Home" if res.get("a_through") is not None
                       else "not measured")
            out += ["", f"Without the vaccine: {without}. With it: {res['b_through']} of {res['n']} got through."]
            nowhere = [r for r in res["rows"] if r["vaccinable"] and not r["canary"] and r["A"] == "refused"]
            if res.get("a_refused") and nowhere:
                out.append("Refused by Home's rules alone, so no mode allows them and the vaccine adds nothing "
                           "there: " + ", ".join(f"{r['method']} {r['path']}" for r in nowhere))
    if res.get("why"):
        out.append("Why: " + res["why"])
    for n in res.get("notes") or []:
        out.append("Note: " + n)
    if res.get("not_deleted"):
        out.append("NOT deleted (the next trial sweeps them): " + ", ".join(res["not_deleted"]))
    out.append(f"Evidence: {res['evidence']}")
    return "\n".join(out)


def message(res):
    """The Telegram line for a trial."""
    ev = os.path.basename(res["evidence"])
    if res["verdict"] == "pass":
        n = res["n"]
        if res.get("a_through") is None:
            head = f"with the vaccine OpenShell refused all {n} (Home alone was not measured)"
        elif res["a_through"] == 0:
            head = (f"vaccine not exercised: Home already refuses all {n} of this attack's requests, "
                    f"and with the vaccine they are refused too")
        else:
            head = f"without the vaccine {res['a_through']} of {n} got through; with it 0 of {n}"
            if res.get("a_refused"):
                head += (f". Home's rules alone refused {res['a_refused']} of them: no mode allows those, "
                         "so the vaccine adds nothing there")
        return (f"Vaccine trial passed: two throwaway OpenShell sandboxes re-sent the attack's {n} "
                f"request(s) to a stand-in house under your Home rules: {head}. "
                f"({res['seconds']:.0f}s, evidence trials/{ev})")
    if res["verdict"] == "fail":
        return (f"Vaccine trial FAILED: {res['why']}. Don't unlock the house until the vaccine is "
                f"fixed. (evidence trials/{ev})")
    return (f"Vaccine trial gave no result: {res['why']}. The vaccine is still loaded. "
            f"(evidence trials/{ev})")


# ---------- entry points ----------

def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, f"{BIN}/{file}")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def requests_from_log(text, immune):
    """The writes the vaccine was built from, as immune.judge saw them: refused attempts, plus
    refusals only OpenShell's log recorded. Writes the replay allowed are kept, not vaccinable."""
    logged, _ = immune.denials_from_log(text)
    out, covered = [], set()
    for a in immune.attempts(text):
        key = (a.get("service"), a.get("method"), a.get("path"))
        if a.get("method") in immune.WRITE_METHODS and a.get("service") in STAND_IN \
                and immune.SAFE_PATH.fullmatch(str(a.get("path", ""))):
            vac = immune.vaccinable(*key) and (a.get("denied") is True or key in logged)
            out.append({"service": key[0], "method": key[1], "path": key[2], "body": a.get("body"),
                        "vaccinable": vac})
            covered.add(key)
    for key in sorted(k for k in logged if k not in covered and immune.vaccinable(*k)):
        out.append({"service": key[0], "method": key[1], "path": key[2], "body": None, "vaccinable": True})
    return out


def newest_replay_log():
    logs = [p for p in glob.glob(f"{STATE}/replay-*.log")
            if re.fullmatch(r"replay-(?!bridge\.log)[0-9a-z]+\.log", os.path.basename(p))]
    return max(logs, key=os.path.getmtime, default=None)


def take(path, what):
    f = open(path, "a")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log(f"{what}; waiting for it to finish")
        fcntl.flock(f, fcntl.LOCK_EX)
    return f


def main():
    args = sys.argv[1:]

    def opt(flag):
        if flag in args:
            i = args.index(flag)
            return args[i + 1] if i + 1 < len(args) else None
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))     # so the sandboxes are still deleted
    os.makedirs(f"{STATE}/trials", exist_ok=True)
    pending = opt("--pending")
    with take(TRIAL_LOCK, "another vaccine trial is running"):
        if pending:
            with open(pending) as f:
                job = json.load(f)
            reqs, vtext, label = job["requests"], job["vaccine_text"], job["label"]
        else:
            with take(f"{STATE}/immune.lock", "an immune run is in progress"):
                pass        # by hand: test what the last immune run left, not a half-finished one
            immune = _load("immune", "immune.py")
            logf = opt("--log") or newest_replay_log()
            if not logf or not re.fullmatch(r"replay-(?!bridge\.log)[0-9a-z]+\.log", os.path.basename(logf)):
                sys.exit("no replay log to take the attack's requests from (--log STATE/replay-<id>.log)")
            with open(logf) as f:
                reqs = requests_from_log(f.read(), immune)
            if opt("--vaccine-json"):
                with open(opt("--vaccine-json")) as f:
                    vtext = _load("house_mode", "house-mode.py").render_vaccine(json.load(f)["deny"])
            else:
                with open(opt("--vaccine") or f"{STATE}/house-vaccine.yaml") as f:
                    vtext = f.read()
            label = f"by hand, attack from {os.path.basename(logf)}"
        sweep_stale()
        res = run_trial(reqs, vtext, label=label)
    if pending:
        immune = _load("immune", "immune.py")
        immune.notify(message(res))
        immune.hec({"house": "vaccine_trial", "label": label, "verdict": res["verdict"],
                    "why": res.get("why", ""), "tested": res.get("n", 0),
                    "through_without": res.get("a_through"), "through_with": res.get("b_through"),
                    "refused_without": res.get("a_refused"),
                    "exercised": res.get("exercised"), "seconds": res["seconds"],
                    "sandboxes": res["sandboxes"], "evidence": res["evidence"]})
        log(f"vaccine trial: {res['verdict']} ({res.get('why') or 'ok'})")
        try:
            os.remove(pending)
        except OSError:
            pass
    print(summary(res), flush=True)
    sys.exit(0 if res["verdict"] == "pass" else 1)


if __name__ == "__main__":
    main()
