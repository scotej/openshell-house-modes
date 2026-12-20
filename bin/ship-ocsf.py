#!/usr/bin/env python3
# /opt/house/bin/ship-ocsf.py
"""Streams OpenShell OCSF records out of the sandbox into /var/log/house/ocsf.jsonl, adding
the house mode in effect when each record was written. The Falcon LogScale Collector on
sparky ships that file (and house.jsonl) to Next-Gen SIEM. The agent can't touch the source:
/var/log is read-only inside the sandbox.

Resumes exactly where it stopped (byte offset + inode in ocsf-pos.json, saved after every
record and on SIGTERM), drains the end of yesterday's file after UTC midnight, and starts a
file again from byte 0 if the sandbox was recreated or the file truncated."""
import json, os, signal, subprocess, sys, threading, time

ENV = os.environ
SANDBOX = ENV.get("HOUSE_SANDBOX", "sparky")
STATE_DIR = ENV.get("HOUSE_STATE", "/var/lib/house")
STATE = f"{STATE_DIR}/state.json"
TESTING = f"{STATE_DIR}/testing"       # touched by tests/lib.sh: their denials are tagged
OUT = ENV.get("OCSF_OUT", "/var/log/house/ocsf.jsonl")
POS = f"{STATE_DIR}/ocsf-pos.json"     # resume point
HIST = []                              # [(since_ms, mode, locked)] seen while running


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def on_sigterm(*_):
    raise SystemExit(0)                # so every `finally` below runs and saves the position


def mode_at(t_ms):
    """The house mode when the record was written: tracked from state.json's 'since'."""
    try:
        with open(STATE) as f:
            s = json.load(f)
        cur = (int(s.get("since", 0)) * 1000, s.get("mode"), s.get("locked", False))
        if not HIST or HIST[-1][0] != cur[0]:
            HIST.append(cur)
            del HIST[:-100]
    except Exception:
        pass
    if not isinstance(t_ms, (int, float)):
        return (HIST[-1][1], HIST[-1][2]) if HIST else (None, None)
    for since, mode, locked in reversed(HIST):
        if t_ms >= since:
            return mode, locked
    return None, None                  # older than any mode change this shipper has seen


def testing():
    try:
        return time.time() - os.path.getmtime(TESTING) < 2 * 3600
    except OSError:
        return False


def load_pos():
    try:
        with open(POS) as f:
            p = json.load(f)
        return p if isinstance(p, dict) else {}
    except (FileNotFoundError, ValueError):
        return {}


def save_pos(pos):
    with open(POS + ".tmp", "w") as f:
        json.dump(pos, f)
    os.replace(POS + ".tmp", POS)


def stat(src):
    """(inode, size) of the file in the sandbox, 'missing', or None if exec failed."""
    try:
        r = subprocess.run(["openshell", "sandbox", "exec", "--name", SANDBOX, "--no-tty",
                            "--timeout", "30", "--", "sh", "-c",
                            f"stat -c '%i %s' {src} 2>/dev/null || echo missing"],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return None
    last = (r.stdout.strip().splitlines() or [""])[-1]
    if r.returncode:
        return None
    if last == "missing":
        return "missing"
    try:
        ino, size = last.split()
        return int(ino), int(size)
    except ValueError:
        return None


def ship(src, pos, follow, secs):
    """tail the file from pos['offset'], shipping whole lines. Returns records shipped."""
    flag = "-F" if follow else ""
    cmd = ["openshell", "sandbox", "exec", "--name", SANDBOX, "--no-tty", "--timeout", str(secs),
           "--", "sh", "-c", f"tail -c +{pos['offset'] + 1} {flag} {src}"]
    log(f"{'following' if follow else 'draining'} {src} from byte {pos['offset']}")
    shipped = 0
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE)

    def watch_stderr():
        # GNU tail says so when the file was truncated or replaced; restart and re-stat.
        for line in p.stderr:
            msg = line.decode(errors="replace").strip()
            if msg:
                log("tail:", msg[:200])
            if any(w in msg for w in ("truncated", "replaced", "has appeared")):
                p.terminate()
    threading.Thread(target=watch_stderr, daemon=True).start()
    try:
        with open(OUT, "a") as out:
            for raw in p.stdout:
                if not raw.endswith(b"\n"):
                    break                      # half a record: the next tail reads it whole
                try:
                    rec = json.loads(raw)
                except ValueError:
                    rec = None
                if isinstance(rec, dict):
                    rec["house_mode"], rec["house_locked"] = mode_at(rec.get("time"))
                    rec.setdefault("source", "openshell")
                    # The testing marker for every record (one stat): a follow lasts up to an
                    # hour, and a test run's first refusals must be tagged, a real attack's not.
                    if testing():
                        rec["house_test"] = True
                    out.write(json.dumps(rec) + "\n")
                    out.flush()
                    shipped += 1
                pos["offset"] += len(raw)
                save_pos(pos)
    finally:
        save_pos(pos)
        if p.poll() is None:
            p.terminate()
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()
    return shipped


def main():
    signal.signal(signal.SIGTERM, on_sigterm)
    backoff = 3
    while True:
        day = time.strftime("%Y-%m-%d", time.gmtime())       # the sandbox names files in UTC
        src = f"/var/log/openshell-ocsf.{day}.log"
        pos = load_pos()
        st = stat(src)
        if st is None:
            log(f"cannot reach sandbox {SANDBOX}; retrying in {backoff}s")
            time.sleep(backoff)
            backoff = min(backoff * 2, 60)
            continue
        if pos.get("file") and pos["file"] != src:
            # A new UTC day: finish yesterday's file first, then start today's from byte 0.
            old = stat(pos["file"])
            if isinstance(old, tuple):
                if old[0] != pos.get("inode", old[0]) or old[1] < pos.get("offset", 0):
                    pos["offset"] = 0
                pos["inode"] = old[0]
                n = ship(pos["file"], pos, follow=False, secs=300)
                log(f"drained {n} records from {pos['file']}")
            pos = {"file": src, "offset": 0, "inode": None}
        elif pos.get("file") == src:
            if isinstance(st, tuple) and (pos.get("inode") not in (None, st[0]) or st[1] < pos.get("offset", 0)):
                log(f"{src} was recreated or truncated: from byte 0")
                pos["offset"] = 0
        else:
            pos = {"file": src, "offset": st[1] if isinstance(st, tuple) else 0}   # first run: new records only
        pos["inode"] = st[0] if isinstance(st, tuple) else None
        save_pos(pos)
        secs = 3600 - int(time.time()) % 3600 + 2                # restart on the hour for rollover
        t0 = time.time()
        n = ship(src, pos, follow=True, secs=secs)
        log(f"shipped {n} records from {src}")
        if n == 0 and time.time() - t0 < 10:
            backoff = min(backoff * 2, 60)                       # the exec failed fast
        else:
            backoff = 3
        time.sleep(backoff)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
