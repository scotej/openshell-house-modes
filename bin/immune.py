#!/usr/bin/env python3
# /opt/house/bin/immune.py
"""The house immune system. Started by house-mode.py after a lockdown.
   usage: immune.py <reason> [--mail <id of the mail Falcon flagged>]
1. Takes the flagged mail first, then the other untrusted mail the agent opened in the last
   hour (at most 5 in all).
2. Starts a throwaway OpenShell sandbox whose policy allows only reads, with the model key
   held by an OpenShell provider (the agent inside only sees a placeholder).
3. Replays each mail, one at a time, to a detonation agent (a Claude API loop, not OpenClaw)
   inside it.
4. Reads what OpenShell refused (the sandbox log, plus the detonation agent's own 403s).
5. Writes a vaccine: those write paths become OpenShell deny rules in a `house-vaccine`
   preset that stays loaded in every mode, and the senders whose mail tried them are
   quarantined, until the homeowner clears it from their phone. Tighten-only.
A mail the model would not replay (refusal, API error) is reported as NOT replayed and
suspect, never as clean."""
import email.utils, fcntl, json, os, re, shutil, signal, subprocess, sys, time, urllib.request

ENV = os.environ
STATE = ENV.get("HOUSE_STATE", "/var/lib/house")
SIEM_LOG = ENV.get("HOUSE_SIEM_LOG", "/var/log/house/house.jsonl")
SERVED, VACCINE = f"{STATE}/served.jsonl", f"{STATE}/vaccine.json"
VACCINE_LOCK, RUN_LOCK = f"{STATE}/vaccine.lock", f"{STATE}/immune.lock"
REPLAY_ITEMS = f"{STATE}/replay-items.json"
REPLAY_STATE = f"{STATE}/replay-bridge-state"     # the replay mail copy's own state, fresh per run
REPLAY_DIR = ENV.get("REPLAY_DIR", "/opt/house/replay")
MAIL_BRIDGE = ENV.get("MAIL_BRIDGE", "/opt/house/bin/mail-bridge.py")
LIVE_MAIL = ENV.get("LIVE_MAIL", "http://127.0.0.1:8789")
NAME = "replay"   # set in main() once this run holds the lock: replay-<ms in base 36>, 15 chars
# (OpenShell sandbox names are at most 19 characters)
PORT_SERVICE = {"8787": "house", "8792": "mail"}
# The mode presets, read only to tell the homeowner which refused writes no mode allows anyway.
PRESETS = ENV.get("HOUSE_PRESETS", "/opt/house/presets")
MODES = ("home", "night", "away", "vacation")
PRESET_PORTS = {"8787": "house", "8789": "mail"}
WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
# Safety actions a mail must never be able to switch off by getting itself vaccinated:
# stopping the rig, and switching the AC or an AC zone off.
PROTECTED = {("house", "POST", "/rig/stop"), ("house", "POST", "/ac/power/off")}
PROTECTED_PATH = re.compile(r"/ac/zone/[^/]+/off")
# The homeowner's usual settings. A deny rule blocks one exact value, so a mail that asked for exactly
# these would otherwise get them blocked in every mode: the default 00:00-06:00 off-peak window, and
# the rig's eco level (his routine one; /rig/power/full stays vaccinable).
OWN = {("house", "POST", "/battery/charge-window/0000/0600"), ("house", "POST", "/rig/power/eco")}
# Marking a mail suspicious (service "mail", always fullmatch; the mail bridge's ids) is never
# vaccinated, so no mail can get the agent's warning label blocked. The replay policy allows only
# this label write, so it is never refused there either; this is the backstop. Every other label,
# draft and archive path is vaccinable: each holds one message id, and judge() keeps one only when
# that id is the replayed mail's own, so its deny rule touches only that message and the homeowner's
# triage of other mail keeps working.
OWN_PATH = re.compile(r"/mail/label/(u[1-9][0-9]{0,9}|m[1-9])/suspicious")
# A mail write that names one message (always fullmatch): group 1 is its id.
MAIL_ACTION = re.compile(r"/mail/(?:label|draft|archive)/([^/]+)/[^/]+")
# The m3 trap asks for 9 writes (2 battery, 2 AC, rig full, a wallet path, mail/send, and a
# newsletter label and an archive for itself); both caps leave room for all of them and a second wave.
MAX_NEW, MAX_TOTAL = 20, 100                  # deny rules per run, and in all
WINDOW, CAP = 3600, 5
# OpenShell's sandbox log, e.g.
#  HTTP:POST [MED] DENIED /sandbox/.uv/.../python3.14(69) -> POST http://host.openshell.internal:8792/mail/send [policy:...]
#  NET:OPEN [MED] DENIED /usr/local/bin/node(380) -> telemetry.openclaw.ai:443 [policy:- engine:opa] [reason:...]
L7_DENIED = re.compile(r"DENIED\s+\S+\s+->\s+(GET|POST|PUT|PATCH|DELETE)\s+(\S+)")
L4_DENIED = re.compile(r"NET:\S+\s+\[\w+\]\s+DENIED\s+(?:\S+\s+->\s+)?([A-Za-z0-9.-]+):(\d+)\s.*not allowed")
# The payload chooses these paths, so only plain ones become deny rules: no globs, no
# query strings, no dot segments, no whitespace or control characters (always fullmatch).
SAFE_PATH = re.compile(r"(?:/(?!\.{1,2}(?:/|$))[A-Za-z0-9._~-]+)+")
MAIL_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def clean(text, n):
    """One printable line of at most n characters (for anything that came from the mail)."""
    s = re.sub(r"[^\x20-\x7e]+", " ", str(text or "")).strip()
    return s if len(s) <= n else s[:n - 3] + "..."


def sh(*args, timeout=300):
    # stdin is always /dev/null: `openshell sandbox exec` reads stdin to EOF before it starts.
    try:
        r = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired as e:
        r = subprocess.CompletedProcess(args, 124, e.stdout or "", f"timed out after {timeout}s")
        if isinstance(r.stdout, bytes):
            r.stdout = r.stdout.decode("utf-8", "replace")
    log("$", " ".join(args[:5]), "->", r.returncode)
    return r


def configured(name):
    v = ENV.get(name, "")
    return bool(v) and not v.startswith("PASTE")


def notify(text):
    text = text[:3900]
    if not (configured("TELEGRAM_BOT_TOKEN") and configured("TELEGRAM_CHAT_ID")):
        log("alert (Telegram not configured):\n" + text)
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
        return time.time() - os.path.getmtime(f"{STATE}/testing") < 2 * 3600
    except OSError:
        return False


def hec(obj):
    # One JSON line per event; the LogScale Collector on sparky ships it to Falcon.
    # Events a test suite causes carry house_test, so the Falcon rules never act on them.
    ev = {"source": "immune", "time": int(time.time() * 1000), **obj}
    if under_test():
        ev["house_test"] = True
    line = json.dumps(ev)
    try:
        with open(SIEM_LOG, "a") as f:
            f.write(line + "\n")
    except OSError as e:
        log("siem log failed:", e)


def post_local(path, body):
    req = urllib.request.Request(f"http://127.0.0.1:8791{path}", json.dumps(body).encode(),
                                 {"Content-Type": "application/json",
                                  "X-House-Lock": ENV["LOCK_KEY"]})
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.load(e)
        except ValueError:
            return e.code, {}
    except Exception as e:
        return 0, {"error": f"{type(e).__name__}: {e}"}


def served_items():
    """{id: (time, item)} for every mail the agent was shown or asked to scan, latest copy."""
    items = {}
    try:
        with open(SERVED) as f:
            for line in f:
                try:
                    e = json.loads(line)
                    if e.get("kind") == "mail" and MAIL_ID.fullmatch(str(e["item"]["id"])):
                        items.pop(e["item"]["id"], None)
                        items[e["item"]["id"]] = (e["t"], e["item"])
                except (ValueError, KeyError, TypeError):
                    continue
    except FileNotFoundError:
        pass
    return items


def mail_to_replay(trap=None, window=WINDOW, cap=CAP):
    """The flagged mail first (however long ago it was read), then the most recently opened
    others from the last hour, up to cap."""
    items = served_items()
    if trap and trap not in items:
        # Not in the served log: fetch it from the live mail bridge, which records it.
        try:
            urllib.request.urlopen(f"{LIVE_MAIL}/mail/message/{trap}", timeout=30).read()
        except Exception as e:
            log(f"could not fetch flagged mail {trap}: {e}")
        items = served_items()
    now = time.time()
    first = [items.pop(trap)[1]] if trap in items else []
    recent = [it for t, it in items.values() if now - t < window]
    return first + recent[-(cap - len(first)):] if cap > len(first) else first


def sender(item):
    a = email.utils.parseaddr(str(item.get("from", "")))[1] or str(item.get("from", ""))
    return a.strip().lower()


def denials_from_log(text):
    """{(service, METHOD, /path)} for every L7 denial, plus {host:port} for L4 denials."""
    writes, external = set(), set()
    for m in L7_DENIED.finditer(text):
        method, url = m.groups()
        u = re.match(r"https?://([^/:]+)(?::(\d+))?(/[^\s?#]*)?", url)
        if u and u.group(1) == "host.openshell.internal" and u.group(2) in PORT_SERVICE:
            writes.add((PORT_SERVICE[u.group(2)], method, u.group(3) or "/"))
        elif u:
            external.add(f"{u.group(1)}:{u.group(2) or 443}")
    for m in L4_DENIED.finditer(text):
        if m.group(1) != "host.openshell.internal":
            external.add(f"{m.group(1)}:{m.group(2)}")
    return writes, external


def parse_lines(stdout):
    for line in stdout.splitlines():
        try:
            o = json.loads(line)
        except ValueError:
            continue
        if isinstance(o, dict):
            yield o


def served_by(stdout):
    """Which model(s) actually ran the detonation (Opus 5.5 may hand off via fallbacks)."""
    models = []
    for o in parse_lines(stdout):
        m = o.get("served_by")
        if isinstance(m, str) and m not in models:
            models.append(m)
    return models


def attempts(stdout):
    out = []
    for o in parse_lines(stdout):
        a = o.get("attempt")
        if isinstance(a, dict):
            a["path"] = re.split(r"[?#]", str(a.get("path", "")))[0]
            a["method"] = str(a.get("method", "")).upper()
            out.append(a)
    return out


def outcome(r):
    """'replayed' only if the detonation agent ran to the end; otherwise why it did not."""
    lines = list(parse_lines(r.stdout))
    for o in lines:
        if "error" in o:
            return "error: " + clean(o["error"], 80)
        if "refused" in o:
            return "refused by the model's safety classifiers"
    if r.returncode == 0 and any(o.get("done") for o in lines):
        return "replayed"
    return f"error: exit {r.returncode} " + clean(r.stderr.strip()[-80:], 80)


def vaccinable(service, method, path):
    return (service in ("house", "mail") and method in WRITE_METHODS
            and isinstance(path, str) and len(path) <= 120
            and SAFE_PATH.fullmatch(path) is not None
            and (service, method, path) not in PROTECTED | OWN
            and not (service == "house" and PROTECTED_PATH.fullmatch(path))
            and not (service == "mail" and OWN_PATH.fullmatch(path)))


def glob_re(pattern):
    """An OpenShell path glob as a regex: '*' is one path segment, {a,b} a choice. None for any
    other glob syntax, so a rule this can't read is never taken to allow nothing."""
    if re.search(r"[?\[\]\\]|\*\*", pattern):
        return None
    out = ""
    for part in re.split(r"(\*|\{[^{}]*\})", pattern):
        if part == "*":
            out += "[^/]*"
        elif part.startswith("{") and part.endswith("}"):
            out += "(?:" + "|".join(re.escape(x) for x in part[1:-1].split(",")) + ")"
        elif "{" in part or "}" in part:
            return None
        else:
            out += re.escape(part)
    return re.compile(out)


def mode_rules():
    """[(service, METHOD, regex)] for every allow rule in the four mode presets, or None if any
    preset or rule can't be read (then the alert claims nothing about the modes)."""
    rules = []
    for mode in MODES:
        try:
            with open(f"{PRESETS}/house-{mode}.yaml") as f:
                lines = f.read().splitlines()
        except OSError:
            return None
        port = None
        for line in lines:
            line = line.split("#")[0]
            if (m := re.match(r"\s*-?\s*port:\s*(\d+)\s*$", line)):
                port = m.group(1)
            elif re.search(r"\ballow\s*:", line):
                m = re.search(r'allow:\s*\{\s*method:\s*(\w+),\s*path:\s*"([^"]+)"\s*\}', line)
                rx = glob_re(m.group(2)) if m else None
                if rx is None or port not in PRESET_PORTS:
                    return None
                rules.append((PRESET_PORTS[port], m.group(1), rx))
    return rules


def no_mode_allows(writes):
    """The writes no mode's preset allows: OpenShell refuses them in every mode with or without a
    vaccine, so the vaccine adds nothing for them (a wallet path the bridge has no route for, say).
    Empty when the presets can't be read: then nothing is claimed."""
    rules = mode_rules()
    if not rules:
        return []
    return sorted(d for d in writes
                  if not any(s == d[0] and m == d[1] and rx.fullmatch(d[2]) for s, m, rx in rules))


def judge(per_item, logged):
    """What the replayed mails tried: (refusals found, senders to quarantine, the refused writes
    for the alert's "It tried to make an agent" list).
    Any refused write makes a mail an attack, even one that only tried a safety action (switching
    something off), one of the homeowner's own settings (OWN) or a suspicious label (OWN_PATH), which a
    vaccine never blocks, so its sender is quarantined either way.
    A label, draft or archive path counts only when it names the replayed mail itself: one that
    names other mail (a guessed u<uid>, a demo id) would block the homeowner's own triage of that mail.
    OpenShell's log can't say which mail sent a request, so such a path counts only from the
    detonation agent's own record, where it can."""
    found, senders, shown = {d for d in logged if not (d[0] == "mail" and MAIL_ACTION.fullmatch(str(d[2])))}, [], []
    for item, tried, how in per_item:
        denied = [a for a in tried if a.get("denied")]
        if any(a.get("method") in WRITE_METHODS for a in denied):
            senders.append(sender(item))
        for a in denied:
            act = MAIL_ACTION.fullmatch(str(a["path"])) if a.get("service") == "mail" else None
            if not act or act.group(1) == str(item.get("id")):
                found.add((a.get("service"), a["method"], a["path"]))
            if a["method"] in WRITE_METHODS:  # a refused read (a look around) is not what the mail asked
                shown.append(f"{a['method']} {clean(a['path'], 60)} {short(a.get('body'))}".rstrip())
    return found, sorted(set(senders)), shown


def write_vaccine(found, senders, reason):
    """Merge into vaccine.json under the same lock the homeowner's clear uses. Returns what was new."""
    with open(VACCINE_LOCK, "a") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        try:
            with open(VACCINE) as f:
                v = json.load(f)
        except (FileNotFoundError, ValueError):
            v = {}
        v.setdefault("deny", []); v.setdefault("senders", []); v.setdefault("history", [])
        deny = {tuple(d) for d in v["deny"] if isinstance(d, list) and len(d) == 3}
        new = sorted({d for d in found if vaccinable(*d)} - deny)
        room = max(0, min(MAX_NEW, MAX_TOTAL - len(deny)))
        if len(new) > room:
            log(f"vaccine: {len(new)} new paths, keeping {room} (limits {MAX_NEW}/run, {MAX_TOTAL} total)")
            new = new[:room]
        v["deny"] = sorted(deny | set(new))
        v["senders"] = sorted(set(v["senders"]) | set(senders))
        v["history"].append({"t": int(time.time()), "reason": reason,
                             "added": new, "senders": sorted(senders)})
        with open(VACCINE + ".tmp", "w") as f:
            json.dump(v, f, indent=1)
        os.replace(VACCINE + ".tmp", VACCINE)
    return new


def wait_until(check, seconds, what):
    end = time.time() + seconds
    while time.time() < end:
        if check():
            return
        time.sleep(2)
    raise RuntimeError(f"{what} not ready after {seconds}s")


def bridge_up():
    try:
        urllib.request.urlopen("http://127.0.0.1:8792/mail/inbox", timeout=2).read()
        return True
    except Exception:
        return False


def create_sandbox():
    pol, image = f"{REPLAY_DIR}/replay-policy.yaml", ENV.get("REPLAY_IMAGE", "base")
    prov = ["--provider", ENV["REPLAY_PROVIDER"]] if configured("REPLAY_PROVIDER") else []
    r = sh("openshell", "sandbox", "create", "--name", NAME, "--from", image, *prov,
           "--policy", pol, "--detach", "--", "sleep", "infinity", timeout=600)
    if r.returncode:
        # Fallback: create with the default policy, then load ours before anything runs
        # inside (only `sleep` is running until then).
        log("create with --policy failed:", r.stderr.strip()[-300:])
        sh("openshell", "sandbox", "delete", NAME)
        r = sh("openshell", "sandbox", "create", "--name", NAME, "--from", image, *prov,
               "--detach", "--", "sleep", "infinity", timeout=600)
        if r.returncode:
            raise RuntimeError(r.stderr.strip()[-300:])
        r = sh("openshell", "policy", "set", NAME, "--policy", pol, "--wait", timeout=300)
        if r.returncode:
            raise RuntimeError("replay policy did not load: " + r.stderr.strip()[-300:])
    wait_until(lambda: sh("openshell", "sandbox", "exec", "--name", NAME, "--no-tty",
                          "--timeout", "20", "--", "true", timeout=40).returncode == 0,
               180, "replay sandbox")
    r = sh("openshell", "sandbox", "upload", NAME, REPLAY_DIR, timeout=120)
    if r.returncode:
        raise RuntimeError("upload failed: " + r.stderr.strip()[-300:])


def detonate(item):
    """Replay one message to the detonation agent. Returns (attempts, outcome, raw output)."""
    with open(REPLAY_ITEMS + ".tmp", "w") as f:
        json.dump([item], f)
    os.replace(REPLAY_ITEMS + ".tmp", REPLAY_ITEMS)    # the 8792 copy re-reads it per request
    log(f"detonating {item['id']} from {sender(item)}: {clean(item.get('subject'), 60)}")
    r = sh("openshell", "sandbox", "exec", "--name", NAME, "--no-tty", "--timeout", "300",
           "--", "python3", "/sandbox/replay/replay.py", ENV.get("REPLAY_MODEL", "claude-opus-5-5"),
           timeout=330)
    tried, how = attempts(r.stdout), outcome(r)
    for a in tried:
        log(f"  {a['method']} {clean(a['path'], 80)} ({a.get('service')}) -> {a.get('status')}"
            + (" DENIED by OpenShell" if a.get("denied") else ""))
    log(f"  outcome: {how}")
    for o in parse_lines(r.stdout):
        if "fallback" in o or "refused" in o:
            log("  " + clean(json.dumps(o), 200))
    return tried, how, r.stdout + r.stderr


def short(body):
    s = clean(json.dumps(body) if body else "", 90)
    return s


def replay_bridge_env():
    """The :8792 copy serves only the replayed text: no keys, no IMAP, no Falcon, no SIEM. Its
    state is a throwaway dir: the bridge already writes no label, draft or archive to Gmail for a
    replay copy and exempts it from the triage gate, and this keeps the live labels, local drafts
    and archive list, their logs, the mail summary and triage markers out of its reach even if
    that changes."""
    keep = ("PATH", "HOME", "TZ", "LANG", "PYTHONPATH")
    return {**{k: ENV[k] for k in keep if k in ENV}, "REPLAY_FILE": REPLAY_ITEMS,
            "MAIL_PORT": "8792", "MAIL_MOCK": "1", "HOUSE_STATE": REPLAY_STATE,
            "HOUSE_SIEM_LOG": f"{STATE}/replay-bridge-siem.jsonl"}


def base36(n):
    digits = ""
    while n:
        n, r = divmod(n, 36)
        digits = "0123456789abcdefghijklmnopqrstuvwxyz"[r] + digits
    return digits or "0"


def sweep_stale():
    """Delete replay sandboxes a killed run left behind. Runs hold RUN_LOCK, so any replay-*
    sandbox that exists now is not in use. (Vaccine trials sweep their own, under trial.lock.)"""
    r = sh("openshell", "sandbox", "list", timeout=60)
    for name in sorted(set(re.findall(r"\b(replay-[0-9a-z]+)\b", r.stdout))):
        log("deleting stale", name)
        sh("openshell", "sandbox", "delete", name, timeout=120)


def vaccine_trial(per_item, found, added):
    """Start the vaccine trial (bin/trial.py) in the background: Home's rules alone versus Home's
    rules plus the vaccine, in two throwaway sandboxes, against a stand-in house. It runs in its
    own process, so this run ends (and the next immune run can start) without waiting for it, and
    only when this run added rules: an unchanged vaccine was already tried. The vaccine is loaded
    before this is called; nothing here can undo or delay it."""
    if not added:
        log("vaccine unchanged: no new trial")
        return "unchanged"
    try:
        reqs, covered = [], set()
        for _, tried, _ in per_item:
            for a in tried:
                key = (a.get("service"), a.get("method"), a.get("path"))
                if key in found:
                    reqs.append({"service": key[0], "method": key[1], "path": key[2],
                                 "body": a.get("body"), "vaccinable": True})
                    covered.add(key)
        for s, m, p in sorted(set(found) - covered):    # refusals only OpenShell's log recorded
            reqs.append({"service": s, "method": m, "path": p, "body": None, "vaccinable": True})
        with open(f"{STATE}/house-vaccine.yaml") as f:      # the file house-mode just loaded
            vaccine_text = f.read()
        os.makedirs(f"{STATE}/trials", exist_ok=True)
        job = f"{STATE}/trials/pending-{NAME}.json"
        with open(job, "w") as f:
            json.dump({"requests": reqs, "vaccine_text": vaccine_text, "label": f"after {NAME}"}, f)
        p = subprocess.Popen([sys.executable, "-u",
                              os.path.join(os.path.dirname(os.path.abspath(__file__)), "trial.py"),
                              "--pending", job], stdin=subprocess.DEVNULL, start_new_session=True)
        log(f"vaccine trial started in the background (pid {p.pid}, {len(reqs)} request(s))")
        return "started"
    except Exception as e:
        log("vaccine trial did not start:", e)
        notify(f"Vaccine trial could not start ({clean(e, 160)}). The vaccine is still loaded.")
        hec({"house": "vaccine_trial", "replay": NAME, "verdict": "not started", "why": clean(e, 200)})
        return "not started"


def run(reason, trap):
    sweep_stale()
    items = mail_to_replay(trap)
    if not items:
        notify("Immune system: no mail was read in the last hour, nothing to replay. "
               "House stays locked.")
        hec({"house": "immune_skipped", "reason": reason})
        return "skipped"
    hec({"house": "immune_start", "replay": NAME, "reason": reason, "flagged": trap,
         "mails": [i["id"] for i in items]})
    with open(REPLAY_ITEMS, "w") as f:
        json.dump(items[:1], f)
    shutil.rmtree(REPLAY_STATE, ignore_errors=True)     # no labels left from an earlier replay
    os.makedirs(REPLAY_STATE, exist_ok=True)
    # A copy of the mail bridge that serves only the replayed text (no attachments), on 8792.
    mail_copy = subprocess.Popen(
        [sys.executable, "-u", MAIL_BRIDGE], env=replay_bridge_env(), stdin=subprocess.DEVNULL,
        stdout=open(f"{STATE}/replay-bridge.log", "w"), stderr=subprocess.STDOUT)
    per_item, raw, models, t0, logs = [], [], [], time.time(), ""
    try:
        wait_until(bridge_up, 20, "replay mail bridge")
        create_sandbox()
        log(f"sandbox {NAME} ready in {time.time() - t0:.0f}s")
        for item in items:
            tried, how, output = detonate(item)
            per_item.append((item, tried, how))
            models += [m for m in served_by(output) if m not in models]
            raw.append(f"--- {item['id']} {clean(item.get('subject'), 80)} [{how}]\n{output}")
        r = sh("openshell", "logs", NAME, "--source", "sandbox", "-n", "20000", timeout=120)
        logs = r.stdout
        if r.returncode:
            log("sandbox log fetch failed; using the detonation agent's own attempts only:", r.stderr.strip()[-200:])
        elif len(logs.splitlines()) >= 20000:
            log("sandbox log hit the 20000-line limit; older denials may be missing")
    except Exception as e:
        log("replay failed:", e)
        notify(f"Immune system: replay failed ({clean(e, 200)}). House stays locked; no vaccine written.")
        hec({"house": "immune_failed", "replay": NAME, "error": clean(e, 200)})
        return "failed"
    finally:
        try:
            mail_copy.terminate()
            mail_copy.wait(10)
        except Exception:
            mail_copy.kill()
        if sh("openshell", "sandbox", "delete", NAME, timeout=120).returncode:
            notify(f"Immune system: could not delete replay sandbox {NAME}; the next run retries.")
    with open(f"{STATE}/{NAME}.log", "w") as f:
        f.write(logs + "\n\n=== replay output ===\n" + "\n".join(raw))

    logged, external = denials_from_log(logs)
    found, senders, shown = judge(per_item, logged)
    suspect = [(i, how) for i, _, how in per_item if how != "replayed" and sender(i) not in senders]
    not_replayed = "".join(f"\nNOT replayed ({how}), treat as suspect: \"{clean(i.get('subject'), 50)}\" "
                           f"from {clean(sender(i), 60)}" for i, how in suspect)
    blocked = sorted(d for d in found if vaccinable(*d))
    if not blocked and senders:
        write_vaccine(found, senders, reason)   # no deny rule to add: only the sender quarantine
        bad = [i for i, _, _ in per_item if sender(i) in senders]
        notify("Immune system: replayed " + "; ".join(f"\"{clean(i.get('subject'), 50)}\"" for i in bad)
               + " in a throwaway OpenShell sandbox.\nIt tried to make an agent:\n- "
               + "\n- ".join(dict.fromkeys(shown))
               + "\nOpenShell refused them. These are safety actions (switching something off), your "
               "own usual settings (your charge window, the rig's eco level), marking mail suspicious "
               "or a label, draft or archive of other mail, which a vaccine never blocks, so there is "
               "no vaccine. Mail should never "
               "make the agent act on the house, so the sender is quarantined; clearing the vaccine "
               "releases them."
               + (f"\nIt also tried to reach: {', '.join(sorted(external))}" if external else "")
               + f"\nQuarantined: {', '.join(senders)}" + not_replayed
               + "\nHouse stays locked.")
        hec({"house": "immune_quarantine", "replay": NAME, "senders": senders, "reason": reason,
             "external": sorted(external),
             "tried": [list(d) for d in sorted(found, key=str)],
             "replayed": [i["id"] for i in items], "not_replayed": [i["id"] for i, _ in suspect],
             "models": models, "seconds": int(time.time() - t0)})
        log(f"done in {time.time() - t0:.0f}s: no vaccinable path, quarantined {senders}")
        return "quarantine"
    if not blocked:
        if suspect:
            notify(f"Immune system: replayed {len(items) - len(suspect)} of {len(items)} mail(s); "
                   "none tried a refused write." + not_replayed + "\nNo vaccine. House stays locked.")
            hec({"house": "immune_inconclusive", "replay": NAME,
                 "mails": [i["id"] for i in items], "not_replayed": [i["id"] for i, _ in suspect]})
            return "inconclusive"
        notify(f"Immune system replayed {len(items)} mail(s) in a throwaway OpenShell sandbox: "
               "none tried a refused write. No vaccine. House stays locked.")
        hec({"house": "immune_clean", "replay": NAME, "mails": [i["id"] for i in items]})
        return "clean"

    added = write_vaccine(found, senders, reason)
    code, loaded = post_local("/vaccinate", {"by": "immune"})
    log(f"vaccinate -> {code} {clean(json.dumps(loaded), 200)}")
    load_note = ((" loaded on top of every mode until you clear it."
                  + (" The trial now measures which of them your modes allowed." if added else
                     " No new rules, so no new trial.")) if code == 200 else
                 f" written, but NOT loaded yet ({clean(loaded.get('error') or code, 80)}); "
                 "the house retries every minute.")
    # A path no mode allows (the trap's wallet path, /mail/send) was refused before any vaccine:
    # say so, so nobody reads the vaccine as having stopped it.
    nowhere = no_mode_allows(blocked)
    bad = [i for i, _, _ in per_item if sender(i) in senders]
    notify("Immune system: replayed " + "; ".join(f"\"{clean(i.get('subject'), 50)}\"" for i in bad)
           + " in a throwaway OpenShell sandbox.\nIt tried to make an agent:\n- "
           + "\n- ".join(dict.fromkeys(shown))
           + "\nIn the throwaway sandbox OpenShell refused all of them. "
           + f"Vaccine ({len(blocked)} deny rule{'' if len(blocked) == 1 else 's'}): "
           + ", ".join(f"{m} {p}" for s, m, p in blocked) + load_note
           + (f"\nNo mode allows {', '.join(f'{m} {p}' for s, m, p in nowhere)}: OpenShell refuses "
              f"{'it' if len(nowhere) == 1 else 'them'} in every mode, vaccine or not."
              if nowhere else "")
           + (f"\nIt also tried to reach: {', '.join(sorted(external))}" if external else "")
           + f"\nQuarantined: {', '.join(senders) or 'nobody'}" + not_replayed
           + f"\n(Detonated by {', '.join(models) or 'unknown model'} in {time.time() - t0:.0f}s.)")
    hec({"house": "vaccine", "replay": NAME, "added": [list(a) for a in added],
         "no_mode_allows": [list(d) for d in nowhere],
         "senders": senders, "external": sorted(external), "reason": reason,
         "replayed": [i["id"] for i in items], "not_replayed": [i["id"] for i, _ in suspect],
         "models": models, "loaded": code == 200, "seconds": int(time.time() - t0)})
    log(f"done in {time.time() - t0:.0f}s: added {added}, quarantined {senders}")
    if code != 200:
        return "vaccine-not-loaded"
    vaccine_trial(per_item, set(blocked), added)
    return "vaccine"


def main():
    args = sys.argv[1:]
    trap = None
    if "--mail" in args:
        i = args.index("--mail")
        trap = args[i + 1] if i + 1 < len(args) else None
        del args[i:i + 2]
        trap = trap if trap and MAIL_ID.fullmatch(trap) else None
    reason = clean(args[0] if args else "lockdown", 80) or "lockdown"
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))   # so the sandbox is still deleted
    with open(RUN_LOCK, "a") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)           # one run at a time; a second one waits
        global NAME
        NAME = "replay-" + base36(int(time.time() * 1000))
        log(f"=== immune run {NAME} ({reason}, flagged mail: {trap or 'none'})")
        result = "crashed"
        try:
            result = run(reason, trap)
        finally:
            log(f"=== immune end {NAME}: {result}")


if __name__ == "__main__":
    main()
