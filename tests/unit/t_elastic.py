"""The Elastic option: the mail bridge's Elastic Defend scanner (SCANNER=elastic) and
bin/elastic-lock.py, the watcher that turns the house rules' alerts into a lockdown.
usage: python3 tests/unit/t_elastic.py [bin dir]       (default: the repo's bin/)

A fake Elasticsearch on a scratch port answers both searches and honours size, from and the
@timestamp sort. Its "Defend" answers the way the real one did on 9.6.0 (EICAR came back as a
machine-learning hit, endpointelf-v1-model, score 1.0, no signature name): a file the bridge
wrote gets a malware alert on its own path and is quarantined (removed). A fake lockdown door
records what the watcher sends. Nothing leaves 127.0.0.1."""
import contextlib, importlib.util, io, json, os, stat, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unitlib

BIN = unitlib.setup("t_elastic")
st = unitlib.STATE
R = []


def ok(cond, msg):
    R.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + msg, flush=True)


# ---------------------------------------------------------------- fakes
class Fake:
    queries = []                 # (path, auth header, body)
    fail = 0                     # answer this many searches with 503
    defend = "ml96"              # ml96 (the real 9.6.0 shape) | sig | sig0 | ml | none
    alerts = []                  # what .alerts-security.alerts-* holds
    posts = []                   # what the lockdown door got
    door = []                    # answers to give, in turn: "busy", "locked500", "slow"; then 200
    seen_mode = {}


EXT = {"ml96": {"malware_classification": {"identifier": "endpointelf-v1-model", "score": 1.0, "threshold": 0.0}},
       "sig": {"malware_signature": {"primary": {"signature": {"name": "Multi_EICAR"}}}},
       "sig0": {"malware_signature": {"primary": {"signature": {"name": "Multi_EICAR"}}},
                "malware_classification": {"score": 0}},
       "ml": {"malware_classification": {"score": 0.73}}}


class ES(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path == "/lockdown":
            Fake.posts.append({"key": self.headers.get("X-House-Lock"), **body})
            how = Fake.door.pop(0) if Fake.door else "ok"
            if how == "busy":
                return self.reply(500, {"error": "internal error"})
            if how == "locked500":
                return self.reply(500, {"error": "switch failed", "loaded": [], "locked": True})
            if how == "slow":
                time.sleep(2.5)
            return self.reply(200, {"mode": "vacation", "locked": True})
        Fake.queries.append((self.path, self.headers.get("Authorization"), body))
        if Fake.fail:
            Fake.fail -= 1
            return self.reply(503, {"error": "no shard available"})
        f = {k: v for c in body["query"]["bool"]["filter"] for k, v in c.get("term", {}).items()}
        if self.path.startswith("/logs-endpoint.alerts-*/"):
            p = f.get("file.path")
            hits = []
            if p and os.path.exists(p) and Fake.defend != "none":
                Fake.seen_mode[p] = (stat.S_IMODE(os.stat(p).st_mode), stat.S_IMODE(os.stat(os.path.dirname(p)).st_mode))
                os.remove(p)                                      # quarantined
                hits = [{"_source": {"message": "Malware Prevention Alert", "event": {"code": "malicious_file"},
                                     "host": {"name": "house"}, "file": {"path": p, "Ext": EXT[Fake.defend]}}}]
            return self.reply(200, {"hits": {"hits": hits}})
        if self.path.startswith("/.alerts-security.alerts-*/"):
            since = body["query"]["bool"]["filter"][1]["range"]["@timestamp"]["gte"]
            ids = body["query"]["bool"]["filter"][0]["terms"]["kibana.alert.rule.rule_id"]
            hits = [h for h in Fake.alerts if h["_source"]["@timestamp"] >= since
                    and (h["_source"].get("kibana.alert.rule.rule_id") or
                         h["_source"].get("kibana", {}).get("alert", {}).get("rule", {}).get("rule_id")) in ids]
            hits.sort(key=lambda h: h["_source"]["@timestamp"])
            start = body.get("from", 0)
            return self.reply(200, {"hits": {"hits": hits[start:start + body.get("size", 10)]}})
        self.reply(404, {})

    def reply(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


PORT = unitlib.free_port()
srv = ThreadingHTTPServer(("127.0.0.1", PORT), ES)
threading.Thread(target=srv.serve_forever, daemon=True).start()
URL = f"http://127.0.0.1:{PORT}"
SCAN_DIR = os.path.join(st, "scan")


def load_bridge(**env):
    for k in ("SCANNER", "FALCON_MOCK", "ELASTIC_URL", "ELASTIC_API_KEY", "ELASTIC_SCAN_DIR", "ELASTIC_SCAN_WAIT",
              "DIRECT_LOCKDOWN"):
        os.environ.pop(k, None)
    os.environ.update(HOUSE_STATE=st, HOUSE_SIEM_LOG=f"{st}/siem.jsonl", MAIL_MOCK="1", **env)
    spec = importlib.util.spec_from_file_location("mb", os.path.join(BIN, "mail-bridge.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.STATE_DIR == st, "refusing: the bridge is not using the temp state"
    return mod


OUT = io.StringIO()


def scan(mod, job, name, data):
    mod.SCANS[job] = {"job": job}
    with contextlib.redirect_stdout(OUT):
        mod.scan(job, name, data, "m3")
    return mod.SCANS[job]


def verdicts():
    try:
        return [json.loads(l) for l in open(f"{st}/siem.jsonl") if '"malware_verdict"' in l]
    except OSError:
        return []


ELASTIC = dict(SCANNER="elastic", FALCON_MOCK="0", ELASTIC_URL=URL, ELASTIC_API_KEY="unit-key",
               ELASTIC_SCAN_DIR=SCAN_DIR, ELASTIC_SCAN_WAIT="12")

# ---------------------------------------------------------------- the bridge's scanner
mb = load_bridge(SCANNER="elastic", FALCON_MOCK="1")
s = scan(mb, "j0", "eicar.com", mb.eicar())
ok(s.get("mock") is True and s.get("scanner") == "falcon" and not Fake.queries,
   "FALCON_MOCK=1 mocks the scan even with SCANNER=elastic: no Elasticsearch call")

mb = load_bridge(**ELASTIC)
ok(mb.SCANNER == "elastic", "SCANNER=elastic picks Elastic Defend")
t0 = time.time()
s = scan(mb, "j1", "eicar.com", mb.eicar())
took = time.time() - t0
v = verdicts()[-1]
path, auth, q = Fake.queries[-1]
terms = {k: val for c in q["query"]["bool"]["filter"] for k, val in c.get("term", {}).items()}
rng = [c["range"]["@timestamp"] for c in q["query"]["bool"]["filter"] if "range" in c][0]
ok(s["state"] == "done" and s["verdict"] == "malicious" and s["threat_score"] == 100 and s["scanner"] == "elastic",
   f"Defend's alert on the written file (9.6.0's shape: ML score 1.0) is a malicious verdict, score 100: {s}")
ok(v["scanner"] == "elastic" and v["verdict"] == "malicious" and v["mail_id"] == "m3" and v["mock"] is False
   and "house_test" not in v, "...and the malware_verdict event says scanner elastic, for the SIEM rule")
ok(path.startswith("/logs-endpoint.alerts-*/") and auth == "ApiKey unit-key", "...asked logs-endpoint.alerts-* with the API key")
ok(terms.get("event.code") == "malicious_file" and terms.get("file.hash.sha256") == v["sha256"]
   and terms.get("file.path", "").startswith(SCAN_DIR + "/j1-"), f"...for that exact file and hash, malware alerts only: {terms}")
ok(rng.get("format") == "epoch_millis" and t0 * 1000 - 125_000 < rng["gte"] <= t0 * 1000 - 115_000,
   f"...alerts from the last two minutes only (clock skew allowed): {rng}")
ok(list(Fake.seen_mode.values())[-1] == (0o600, 0o700), f"...the file was 0600 in a 0700 folder: {Fake.seen_mode}")
ok(os.listdir(SCAN_DIR) == [], "...nothing is left in the scan folder")
ok(took < 9, f"...the verdict came on the first lookup, 5 s in, not later: {took:.1f} s")

for kind, name, want in (("ml", "invoice.bin", 73), ("sig", "eicar.com", 100), ("sig0", "eicar.com", 100)):
    Fake.defend = kind
    s = scan(mb, "j2" + kind, name, b"\x7fELF fake" if kind == "ml" else mb.eicar())
    ok(s["verdict"] == "malicious" and s["threat_score"] == want,
       f"{'an ML score of 0.73' if kind == 'ml' else 'a signature hit with no score' if kind == 'sig' else 'a signature hit with score 0'}"
       f" -> threat score {want}: {s.get('threat_score')}")

Fake.defend = "none"
n = len(verdicts())
s = scan(mb, "j3", "letter.pdf", b"%PDF-1.7 harmless")
ok(s["verdict"] == "no detection" and s["threat_score"] == 0 and len(verdicts()) == n + 1
   and "not a clean result" in s.get("note", ""),
   f"no alert before ELASTIC_SCAN_WAIT is 'no detection', with a note that it is not a clean result: {s.get('verdict')}")
ok(os.listdir(SCAN_DIR) == [], "...and the bridge removes the file itself")

Fake.defend, Fake.fail = "ml96", 2
s = scan(mb, "j4", "eicar.com", mb.eicar())
ok(s["verdict"] == "malicious", f"two 503s from Elasticsearch are retried, then the verdict: {s.get('verdict')}")

Fake.fail = 99
n = len(verdicts())
s = scan(mb, "j5", "eicar.com", mb.eicar())
Fake.fail = 0
ok(s["state"] == "error" and s["verdict"] == "unknown" and len(verdicts()) == n,
   f"Elasticsearch down for the whole wait: an error, no verdict event: {s.get('state')}")
ok(os.listdir(SCAN_DIR) == [], "...and the file is still removed")

s = scan(mb, "j6", "../../etc/cron.d/x y.com", mb.eicar())
p = [q for q in Fake.queries if "file.path" in json.dumps(q[2])][-1][2]
p = [c["term"]["file.path"] for c in p["query"]["bool"]["filter"] if "file.path" in c.get("term", {})][0]
ok(os.path.dirname(p) == SCAN_DIR and "/" not in os.path.basename(p) and s["verdict"] == "malicious",
   f"an attachment name can't leave the scan folder: {os.path.basename(p)}")

os.chmod(SCAN_DIR, 0o755)
s = scan(mb, "j7", "eicar.com", mb.eicar())
ok(s["verdict"] == "malicious" and list(Fake.seen_mode.values())[-1][1] == 0o700,
   "a scan folder someone opened up (0755) is closed to 0700 before the file is written")
other = os.path.join(st, "elsewhere")
os.makedirs(other)
os.symlink(other, SCAN_DIR + "-link")
n = len(Fake.queries)
mbl = load_bridge(**{**ELASTIC, "ELASTIC_SCAN_DIR": SCAN_DIR + "-link"})
s = scan(mbl, "j8", "eicar.com", mbl.eicar())
ok(s["state"] == "error" and os.listdir(other) == [] and len(Fake.queries) == n,
   f"a scan folder that is a link is refused: nothing written, no lookup: {s.get('error', '')[:60]}")

n = len(Fake.queries)
t0 = time.time()
mbp = load_bridge(**{**ELASTIC, "ELASTIC_URL": "PASTE_ELASTICSEARCH_URL"})
s = scan(mbp, "j9", "eicar.com", mbp.eicar())
ok(s["state"] == "error" and time.time() - t0 < 2 and os.listdir(SCAN_DIR) == [] and len(Fake.queries) == n,
   f"ELASTIC_URL still the PASTE_ placeholder: an error at once, not after the wait: {s.get('error', '')[:50]}")

mb = load_bridge(**{**ELASTIC, "DIRECT_LOCKDOWN": "1"})
calls = []
mb.direct_lockdown = lambda *a: calls.append(a)
s = scan(mb, "j10", "eicar.com", mb.eicar())
ok(s["verdict"] == "malicious" and len(calls) == 1, "with DIRECT_LOCKDOWN=1 a malicious verdict locks the house directly")
mb.CLI_TEST = True
s = scan(mb, "j11", "eicar.com", mb.eicar())
ok(s["verdict"] == "malicious" and len(calls) == 1 and verdicts()[-1].get("house_test") is True,
   "...but a command-line test scan never does, and its verdict is tagged house_test")

env = {"PATH": os.environ["PATH"], "HOUSE_STATE": st, "HOUSE_SIEM_LOG": f"{st}/siem.jsonl", "MAIL_MOCK": "1",
       "PYTHONDONTWRITEBYTECODE": "1", **ELASTIC}
n = len(verdicts())
r = subprocess.run([sys.executable, os.path.join(BIN, "mail-bridge.py"), "--test-scan"], capture_output=True,
                   text=True, env=env, timeout=60)
last = verdicts()[-1] if len(verdicts()) > n else {}
ok(r.returncode == 0 and "'verdict': 'malicious'" in r.stdout and last.get("house_test") is True and last.get("mail_id") is None,
   f"--test-scan prints Defend's verdict and tags its event as a test: {r.stdout.strip()[-80:]}")

# ---------------------------------------------------------------- elastic-lock.py
def load_lock(**env):
    for k in ("ELASTIC_URL", "ELASTIC_API_KEY", "LOCK_KEY", "ELASTIC_LOCK_URL", "ELASTIC_POLL"):
        os.environ.pop(k, None)
    os.environ.update(HOUSE_STATE=st, **env)
    spec = importlib.util.spec_from_file_location("el", os.path.join(BIN, "elastic-lock.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_lock(extra):
    return subprocess.run([sys.executable, os.path.join(BIN, "elastic-lock.py"), "--once"], capture_output=True,
                          text=True, env={"PATH": os.environ["PATH"], "HOUSE_STATE": st, **extra}, timeout=30)


r = run_lock({})
ok(r.returncode != 0 and "ELASTIC_URL is not set" in r.stderr and not os.path.exists(f"{st}/elastic-lock.json"),
   f"the watcher refuses to start without its settings: {r.stderr.strip()[:60]}")
r = run_lock({"ELASTIC_URL": "PASTE_ELASTICSEARCH_URL", "ELASTIC_API_KEY": "PASTE_ELASTIC_API_KEY", "LOCK_KEY": "k"})
ok(r.returncode != 0 and "ELASTIC_URL is not set" in r.stderr, "...or with the PASTE_ placeholders still in house.env")

LOCK = dict(ELASTIC_URL=URL, ELASTIC_API_KEY="unit-key", LOCK_KEY="unit-lock-key", ELASTIC_LOCK_URL=f"{URL}/lockdown")
el = load_lock(**LOCK)
state = el.load_state()
T0 = time.time() + 1
iso = lambda dt: el.iso(T0 + dt)          # alert times, fixed relative to the watcher's first start
MAILR, BLOCKR = "house-malicious-mail-attachment", "house-repeated-openshell-blocks"


def alert(uid, rule_id, ts, nested=False, **src):
    if nested:
        return {"_id": uid, "_source": {"@timestamp": ts, "kibana": {"alert": {"uuid": uid, "rule": {"rule_id": rule_id}}}, **src}}
    return {"_id": uid, "_source": {"@timestamp": ts, "kibana.alert.uuid": uid, "kibana.alert.rule.rule_id": rule_id, **src}}


def poll(mod=None, s=None):
    with contextlib.redirect_stdout(OUT):
        (mod or el).poll(s if s is not None else state)


def posts_since(n):
    return Fake.posts[n:]


Fake.alerts = [alert("a-old", MAILR, iso(-3600), mail_id="m3"),
               alert("a-early", MAILR, iso(-60), mail_id="m2"),      # before the first start, inside the overlap
               alert("a-blocks", BLOCKR, iso(1), nested=True),
               alert("a-mail", MAILR, iso(2), mail_id="m3"),
               alert("a-defend", "some-other-rule", iso(3)),
               alert("a-test", MAILR, iso(4), mail_id="m4", house_test=True)]
poll()
got = list(Fake.posts)
ok(len(got) == 1 and got[0].get("reason") == "elastic: House: malicious mail attachment",
   f"the new house alerts in one poll make one lockdown, named for the attachment rule: {[p.get('reason') for p in got]}")
ok(got and got[0]["by"] == "elastic" and got[0]["key"] == "unit-lock-key", "...it says by elastic and carries LOCK_KEY")
ok(got and got[0].get("mail_id") == "m3", "...and hands the flagged mail's id to the immune system")
ok("a-early" not in state["done"] and "m2" not in json.dumps(got),
   "alerts from before the watcher's first start never count, even inside the re-read window")
ok("a-test" in state["done"] and "m4" not in json.dumps(got) and "a-defend" not in state["done"],
   "an alert on a test's own event is skipped; other rules' alerts (Defend's own) are never read")

poll()
ok(len(Fake.posts) == 1, "the same alerts never lock twice")
el2 = load_lock(**LOCK)
s2 = el2.load_state()
poll(el2, s2)
ok(len(Fake.posts) == 1, "...not even after a restart: the handled ids are saved")
ok(s2["since"] == Fake.alerts[-1]["_source"]["@timestamp"], "...and the window moves on to the newest alert")

n = len(Fake.posts)
Fake.alerts.append(alert("a-late", MAILR, iso(3.5), mail_id="m5"))     # stamped before the newest, seen late
poll(el2, s2)
ok([p.get("mail_id") for p in posts_since(n)] == ["m5"],
   "an alert that becomes searchable after a later one is still read: the last 5 minutes are re-read each poll")

n = len(Fake.posts)
Fake.alerts.append(alert("a-bad", MAILR, iso(6), mail_id="../x"))
poll(el2, s2)
ok(len(posts_since(n)) == 1 and "mail_id" not in posts_since(n)[0], "a mail id that isn't one is dropped")

n = len(Fake.posts)
Fake.alerts.append(alert("a-blocks2", BLOCKR, iso(7)))
poll(el2, s2)
ok([p.get("reason") for p in posts_since(n)] == ["elastic: House: repeated OpenShell blocks"],
   "a refusal alert alone locks with the refusal rule's name")

n = len(Fake.posts)
tied = iso(8)
Fake.alerts += [alert(f"a-tie{i:03d}", BLOCKR, tied) for i in range(250)] + [alert("a-after", MAILR, iso(9), mail_id="m6")]
poll(el2, s2)
ok(len(posts_since(n)) == 1 and posts_since(n)[0].get("mail_id") == "m6" and "a-after" in s2["done"]
   and sum(k.startswith("a-tie") for k in s2["done"]) == 250,
   "250 alerts at one timestamp are paged through: all handled, one lockdown, and the alert after them is read")
poll(el2, s2)
ok(len(posts_since(n)) == 1, "...and none of them comes back on the next poll")

n = len(Fake.posts)
Fake.door = ["busy"]
Fake.alerts.append(alert("a-retry", BLOCKR, iso(10)))
poll(el2, s2)
ok("a-retry" not in s2["done"] and len(posts_since(n)) == 1, "a lockdown that fails before the lock is not marked done")
poll(el2, s2)
ok("a-retry" in s2["done"] and len(posts_since(n)) == 2, "...and is sent again on the next poll")

n = len(Fake.posts)
Fake.door = ["locked500"]
Fake.alerts.append(alert("a-locked", BLOCKR, iso(11)))
poll(el2, s2)
poll(el2, s2)
ok("a-locked" in s2["done"] and len(posts_since(n)) == 1,
   "a failed switch that still locked the house is not sent again: house-mode retries Vacation itself")

n = len(Fake.posts)
el2.LOCK_TIMEOUT = 1
Fake.door = ["slow"]
Fake.alerts.append(alert("a-slow", BLOCKR, iso(12)))
poll(el2, s2)
el2.LOCK_TIMEOUT = 180
poll(el2, s2)
ok("a-slow" not in s2["done"] and len(posts_since(n)) == 1,
   "a lockdown that times out is not sent again at once: house-mode may still be finishing it")
with open(f"{st}/state.json", "w") as f:
    json.dump({"mode": "vacation", "locked": True}, f)
poll(el2, s2)
ok("a-slow" in s2["done"] and len(posts_since(n)) == 1, "...and once house-mode's saved state says locked, it is done")
os.remove(f"{st}/state.json")

n = len(Fake.posts)
Fake.door = ["busy"]
Fake.alerts.append(alert("a-crash", BLOCKR, iso(12.5)))
poll(el2, s2)
with open(f"{st}/state.json", "w") as f:
    json.dump({"mode": "vacation", "locked": True}, f)
poll(el2, s2)
os.remove(f"{st}/state.json")
ok("a-crash" in s2["done"] and len(posts_since(n)) == 1,
   "house-mode failing after it saved the lock: not sent again, the saved state shows the lock")

n = len(Fake.posts)
Fake.door = ["busy"] * 3
Fake.alerts.append(alert("a-backoff", BLOCKR, iso(12.7)))
for _ in range(5):
    poll(el2, s2)
ok("a-backoff" not in s2["done"] and len(posts_since(n)) == 3,
   "a lockdown that keeps failing is sent 3 times, then waits 10 minutes between sends")
el2.PENDING["next"] = 0
poll(el2, s2)
ok("a-backoff" in s2["done"] and len(posts_since(n)) == 4, "...and goes through on the next send")

n = len(Fake.posts)
el2.LOCK_URL = f"http://127.0.0.1:{unitlib.free_port(avoid=(PORT,))}/lockdown"
Fake.alerts.append(alert("a-down", BLOCKR, iso(13)))
poll(el2, s2)
ok("a-down" not in s2["done"], "with house-mode not running the alert stays pending")
el2.LOCK_URL = f"{URL}/lockdown"
poll(el2, s2)
ok("a-down" in s2["done"] and len(posts_since(n)) == 1, "...and locks once it is back")

s4 = {"since": el2.iso(time.time() + 3600), "floor": el2.iso(time.time() + 3600), "done": {}}
poll(el2, s4)
ok(el2.epoch(s4["since"]) < time.time() + 120 and el2.epoch(s4["floor"]) <= time.time(),
   "a window left ahead of this host's clock (a fast clock, or an alert stamped ahead) is pulled back to now")

with open(f"{st}/elastic-lock.json", "w") as f:
    json.dump({"since": iso(14), "done": ["a-down"]}, f)
s3 = load_lock(**LOCK).load_state()
ok(s3["done"].get("a-down") and s3["floor"] == s3["since"], "an older state file (a plain list of ids) still loads")

srv.shutdown()
print(f"---- {sum(R)}/{len(R)} checks passed")
sys.exit(0 if all(R) else 1)
