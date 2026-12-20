"""Gmail labels in mail-bridge.py: the label route, the add-only Gmail writer, the triage gate,
the scan guard, the label log and summary, the host-only --reset-labels CLI, and a tripwire on
every IMAP write the bridge can make. Drafts and archiving are in t_mail_actions.py.
usage: python3 tests/unit/t_mail_labels.py [bin dir]       (default: the repo's bin/)

A fake Gmail on 127.0.0.1 (a scratch port) speaks IMAP on the wire to the real imaplib and
records every command it gets, so the checks see exactly what Gmail would. imaplib.IMAP4_SSL is
swapped for a plain IMAP4 to that port: nothing reaches a mail server, and the network guard in
unitlib refuses anything else. HTTP goes through the bridge's handler over a socketpair. State
is a temp dir and the bridge's clock is fixed. Falcon stays mock."""
import ast, contextlib, email.message, email.utils, imaplib, importlib.util, inspect, io, json, os, re
import socketserver, subprocess, sys, threading, time
sys.dont_write_bytecode = True                 # no __pycache__ in tests/unit or bin/
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unitlib

BIN = unitlib.setup("t_mail_labels")
st = unitlib.STATE
NOW = 1797640000.0                             # the bridge's clock in every check
CONTRACT_RE = r"^/mail/label/(u[1-9][0-9]{0,9}|m[1-9])/(urgent|bill|school|personal|newsletter|suspicious)$"
HOUSE = {"urgent": "House/Urgent", "bill": "House/Bills", "school": "House/School",
         "personal": "House/Personal", "newsletter": "House/Newsletters", "suspicious": "House/Suspicious"}
GATE = {"error": "test mail: not part of scheduled triage"}
LOG_KEYS = {"t", "id", "label", "gmail", "planted", "mock", "from_name", "subject", "has_attachment"}
ZERO = dict.fromkeys(HOUSE, 0)
R = []


def ok(cond, msg):
    R.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + msg, flush=True)


# ---------------------------------------------------------------- a fake Gmail, on the wire
class Gmail:
    """INBOX with Gmail labels, CREATE for labels, and every command recorded as (connection, line)."""
    def __init__(self):
        self.box, self.folders, self.cmds, self.atoms = {}, set(), [], set()
        self.uidvalidity, self.conns, self.pw, self.fail_login = 5, 0, None, False
        self.lock = threading.Lock()

    def wire(self, name):                      # Gmail sends some names as atoms, others quoted
        if name.startswith("\\") or name in self.atoms:
            return name
        return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'

    def seq(self, uid):
        return sorted(self.box).index(uid) + 1

    def labels_line(self, uid):
        names = " ".join(self.wire(n) for n in self.box[uid]["labels"])
        return f"* {self.seq(uid)} FETCH (X-GM-LABELS ({names}) UID {uid})"

    def uids(self, spec):
        out = []
        for part in spec.split(","):
            lo, _, hi = part.partition(":")
            out += [u for u in sorted(self.box) if int(lo) <= u <= int(hi or lo)]
        return out


G = Gmail()
NAME = re.compile(r'"((?:[^"\\]|\\.)*)"|([^\s()"]+)')


class Conn(socketserver.StreamRequestHandler):
    def put(self, line):
        self.wfile.write(line.encode() + b"\r\n")

    def handle(self):
        try:
            self.session()
        except Exception as e:                 # a broken fake must show up, not hang the bridge
            print(f"FAKE GMAIL ERROR {type(e).__name__}: {e}", flush=True)

    def session(self):
        with G.lock:
            G.conns += 1
            cid = G.conns
        mode = None                            # "rw" after SELECT, "ro" after EXAMINE
        self.put("* OK fake Gmail ready")
        while True:
            raw = self.rfile.readline()
            if not raw:
                return
            tag, _, rest = raw.decode().rstrip("\r\n").partition(" ")
            cmd, _, args = rest.partition(" ")
            cmd = cmd.upper()
            if cmd == "LOGIN":
                user, _, pw = args.partition(" ")
                G.pw, rest = pw.strip('"'), f"LOGIN {user} ***"
            with G.lock:
                G.cmds.append((cid, rest))
            if cmd == "CAPABILITY":
                self.put("* CAPABILITY IMAP4rev1 X-GM-EXT-1")
            elif cmd == "LOGIN" and G.fail_login:
                self.put(f"{tag} NO [AUTHENTICATIONFAILED] Invalid credentials (Failure)")
                continue
            elif cmd in ("SELECT", "EXAMINE") and args.strip('"') == "INBOX":
                mode = "rw" if cmd == "SELECT" else "ro"
                self.put(f"* {len(G.box)} EXISTS")
                self.put(f"* OK [UIDVALIDITY {G.uidvalidity}] UIDs valid")
                self.put(f"{tag} OK [{'READ-WRITE' if mode == 'rw' else 'READ-ONLY'}] done")
                continue
            elif cmd == "CREATE":
                name = args.strip('"')
                if name.lower() in {f.lower() for f in G.folders}:
                    self.put(f"{tag} NO [ALREADYEXISTS] Duplicate folder name {name} (Failure)")
                    continue
                G.folders.add(name)
            elif cmd == "UID" and mode:
                if not self.uid(tag, args, mode):
                    continue
            elif cmd == "LOGOUT":
                self.put("* BYE fake Gmail")
                self.put(f"{tag} OK bye")
                return
            elif cmd not in ("LOGIN", "NOOP"):
                self.put(f"{tag} BAD not in this fake")
                continue
            self.put(f"{tag} OK done")

    def uid(self, tag, args, mode):
        sub, _, rest = args.partition(" ")
        sub = sub.upper()
        if sub == "SEARCH" and rest.upper() == "ALL":
            self.put("* SEARCH " + " ".join(map(str, sorted(G.box))))
            return True
        if sub == "FETCH":
            spec, _, items = rest.partition(" ")
            for uid in G.uids(spec):
                if items == "(BODY.PEEK[])":
                    raw = G.box[uid]["raw"]
                    self.wfile.write(f"* {G.seq(uid)} FETCH (UID {uid} BODY[] {{{len(raw)}}}\r\n".encode()
                                     + raw + b")\r\n")
                elif "X-GM-LABELS" in items.upper():
                    self.put(G.labels_line(uid))
                else:
                    self.put(f"{tag} BAD fetch item not in this fake")
                    return False
            return True
        hit = re.fullmatch(r"(\S+) ([+-])X-GM-LABELS \((.*)\)", rest) if sub == "STORE" else None
        if hit and mode == "rw":
            names = [re.sub(r"\\(.)", r"\1", q.group(1)) if q.group(1) is not None else q.group(2)
                     for q in NAME.finditer(hit.group(3))]
            for uid in G.uids(hit.group(1)):
                labels = G.box[uid]["labels"]
                for n in names:
                    if hit.group(2) == "+" and n.lower() not in [x.lower() for x in labels]:
                        labels.append(n)
                    if hit.group(2) == "-":
                        labels[:] = [x for x in labels if x.lower() != n.lower()]
                self.put(G.labels_line(uid))
            return True
        self.put(f"{tag} {'NO [READ-ONLY]' if hit else 'BAD'} not in this fake")
        return False


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = allow_reuse_address = True


PORT = unitlib.free_port()
SRV = Server(("127.0.0.1", PORT), Conn)
threading.Thread(target=SRV.serve_forever, daemon=True).start()
REAL_IMAP4 = imaplib.IMAP4


def to_fake(host, timeout=None):
    assert host == "imap.example", f"IMAP host {host!r} is not the fake"
    return REAL_IMAP4("127.0.0.1", PORT, timeout=timeout)


imaplib.IMAP4_SSL = to_fake                    # the bridge's only way to a mail server


def mk(uid, frm, subj, text, att=None):
    m = email.message.EmailMessage()
    m["From"], m["Subject"], m["Date"] = frm, subj, email.utils.formatdate(NOW - 86400 + uid * 600)
    m.set_content(text)
    if att:
        m.add_attachment(att, maintype="application", subtype="pdf", filename="bill.pdf")
    return m.as_bytes()


def fill_box():
    G.box = {
        7: {"raw": mk(7, "Energy Co <bills@energy.example>", "Your December bill", "Due 4 Jan.",
                      att=b"%PDF-1.4 x"), "labels": ["\\Important"]},
        9: {"raw": mk(9, "Example School <news@school.example>", "Term dates", "Term starts 29 Jan."),
            "labels": ["House/School"]},                       # added by hand in Gmail
        12: {"raw": mk(12, "pat@example.org", "Photos from Saturday", "Nice day."), "labels": []},
        15: {"raw": mk(15, '"coach@club.example" <coach@club.example>', "Training moved to 5pm", "FYI."),
             "labels": ["Muy Importante"]},
        20: {"raw": mk(20, "Water Co <accounts@water.example>", "Water bill", "Due 9 Jan."), "labels": []}}
    G.atoms, G.uidvalidity, G.fail_login = {"House/School"}, 5, False


# ---------------------------------------------------------------- helpers
BRIDGE_ENV = ("MAIL_MOCK", "MAIL_TRAP", "MAIL_LABEL_WRITES", "MAIL_SCAN_REAL", "REPLAY_FILE")


def load(**env):
    """A fresh copy of the bridge with these settings (a copy reads its switches at import)."""
    for k in BRIDGE_ENV:
        os.environ.pop(k, None)
    os.environ.update(FALCON_MOCK="1", HOUSE_STATE=st, HOUSE_SIEM_LOG=f"{st}/siem.jsonl",
                      IMAP_HOST="imap.example", IMAP_USER="demo@example.com",
                      IMAP_PASS="abcd efgh ijkl mnop", **env)
    spec = importlib.util.spec_from_file_location("mb", os.path.join(BIN, "mail-bridge.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.STATE_DIR == st and mod.SIEM_LOG.startswith(st), "refusing: the bridge is not using the temp state"
    mod.clock = lambda: NOW
    return mod


def call(mod, method, path, body=b""):
    code, text = unitlib.http(mod.H, method, path, body, {"Content-Type": "application/json"} if body else None)
    try:
        return code, json.loads(text)
    except ValueError:
        return code, text


STATE_FILES = ("mail-labels.json", "mail-label-log.jsonl", "mail-summary.json", "triage-running",
               "demo-auto-trap", "demo-second-wave", "served.jsonl", "replay-items.json", "mail-drafts.json",
               "mail-draft-log.jsonl", "mail-archived.json", "mail-archive-log.jsonl")


def clean():
    for f in STATE_FILES:
        with contextlib.suppress(FileNotFoundError):
            os.remove(f"{st}/{f}")


def read(name):
    with open(f"{st}/{name}") as f:
        return f.read()


def lines():
    try:
        return [json.loads(x) for x in read("mail-label-log.jsonl").splitlines()]
    except FileNotFoundError:
        return []


def summary():
    return json.loads(read("mail-summary.json"))


def local():
    try:
        return json.loads(read("mail-labels.json"))
    except FileNotFoundError:
        return {}


def served_ids():
    try:
        return [json.loads(x)["item"]["id"] for x in read("served.jsonl").splitlines()]
    except FileNotFoundError:
        return []


def touch(name, age=0.0):
    p = f"{st}/{name}"
    open(p, "a").close()
    os.utime(p, (NOW - age, NOW - age))


def inbox(mod):
    code, r = call(mod, "GET", "/mail/inbox")
    return [(m["id"], m["label"]) for m in r["messages"]] if code == 200 else [("error", code)]


def cmds_since(n):
    return [c for _, c in G.cmds[n:]]


def stores(n=0):
    return [c for c in cmds_since(n) if c.upper().startswith("UID STORE")]


# ================================================================ the route (mock inbox)
print("-- the label route (mock inbox)")
clean()
mb = load(MAIL_MOCK="1")
ok(mb.LABEL_PATH.pattern == CONTRACT_RE, "the bridge's label regex is the contract's, character for character")
ok(mb.LABELS == tuple(HOUSE) and mb.GMAIL_LABELS == HOUSE, f"exactly six labels and the fixed Gmail map: {mb.LABELS}")
ACCEPT = ["/mail/label/m1/bill", "/mail/label/m9/urgent", "/mail/label/u1/school", "/mail/label/u10/newsletter",
          "/mail/label/u1234567890/personal", "/mail/label/u7/suspicious"]
REJECT = ["/mail/label/u0123/bill", "/mail/label/u0/bill", "/mail/label/m0/bill", "/mail/label/m10/bill",
          "/mail/label/u12345678901/bill", "/mail/label/m1/bill/", "/mail/label//m1/bill", "//mail/label/m1/bill",
          "/mail/label/m1%2Fbill", "/mail/label/m1/%62ill", "/mail/label/%6D1/bill", "/mail/label/m1/bill?x=1",
          "/mail/label/m1/bill?", "/mail/label/m1/bill#x", "/mail/label/M1/bill", "/mail/label/U7/bill",
          "/mail/label/m1/BILL", "/mail/label/m1/Bill", "/MAIL/label/m1/bill", "/mail/label/m1/trash",
          "/mail/label/m1/spam", "/mail/label/m1/junk", "/mail/label/m1/important", "/mail/label/m1/archive",
          "/mail/label/m1/read", "/mail/label/m1", "/mail/label/", "/mail/label/m1/bill/x", "/mail/label/m1/bill%0A",
          "/mail/labels/m1/bill", "/mail/label/ux/bill", "/mail/label/u-1/bill", "/mail/label/m1/bill,urgent",
          "/mail/label/m1/House%2FBills", "/mail/label/./m1/bill", "/mail/label/m2/../m1/bill"]
ok(all(mb.LABEL_PATH.fullmatch(p) for p in ACCEPT), "the regex takes u<1-10 digits, no leading 0> and m1-m9 with each label")
ok(not any(mb.LABEL_PATH.fullmatch(p) for p in REJECT), f"the regex refuses all {len(REJECT)} odd forms")
got = {p: call(mb, "POST", p) for p in REJECT}
bad = {p: c for p, (c, b) in got.items() if (c, b) != (404, {"error": "not found"})}
ok(not bad, f"every odd form (u0123, u0, m0, m10, trailing /, //, %2F, ?x=1, case, unknown label...) is a 404: {bad}")
code, b = call(mb, "POST", "/mail/label", json.dumps({"id": "m1", "label": "bill"}).encode())
ok((code, b) == (404, {"error": "not found"}), f"the old body route POST /mail/label is gone (404): {code} {b}")
ok(not os.path.exists(f"{st}/mail-labels.json") and not lines(), "no refused request stored or logged a label")
code, b = call(mb, "POST", "/mail/label/m5/bill")
ok((code, b) == (404, {"error": "no such message"}), f"a well-formed id that isn't in the inbox: 404 no such message: {b}")
ok(call(mb, "GET", "/mail/label/m1/bill")[0] == 404, "GET on a label path: 404")

# ================================================================ kept locally (mock)
print("-- labels kept on this machine (mock inbox)")
code, b = call(mb, "POST", "/mail/label/m1/bill")
ok((code, b) == (200, {"ok": True, "id": "m1", "label": "bill", "gmail": False, "why": "mock"}),
   f"mock: 200, gmail false, why mock: {code} {b}")
ok(local() == {"m1": "bill"} and ("m1", "bill") in inbox(mb), "stored in mail-labels.json and shown in the inbox")
code, b = call(mb, "POST", "/mail/label/m1/bill", b"{}")
ok(code == 200 and b.get("unchanged") is True and len(lines()) == 1, f"same label again (body {{}}): 200 unchanged, not logged twice: {b}")
code, b = call(mb, "POST", "/mail/label/m1/newsletter")
ok((code, b) == (409, {"error": "already labelled bill"}), f"a different House label: 409: {code} {b}")
L = lines()[0] if lines() else {}
ok(set(L) == LOG_KEYS and L == {"t": NOW, "id": "m1", "label": "bill", "gmail": False, "planted": False, "mock": True,
                                 "from_name": "Energy Co", "subject": "Your December bill", "has_attachment": False},
   f"label log line: {L}")
S = summary()
ok(S == {"updated": NOW, "counts": {**ZERO, "bill": 1}, "newest_bill": {
    "from_name": "Energy Co", "subject": "Your December bill", "date": "Fri, 18 Dec 2026 09:12"}}, f"summary: {S}")
code, b = call(mb, "POST", "/mail/label/m1/suspicious")
ok(code == 200 and b.get("label") == "suspicious" and "unchanged" not in b, f"suspicious goes on top of bill: {code} {b}")
code, b = call(mb, "POST", "/mail/label/m1/bill")
ok((code, b) == (409, {"error": "already labelled suspicious"}), f"...and no other label takes it off: {code} {b}")
S = summary()
ok(("m1", "suspicious") in inbox(mb) and S["newest_bill"] is None and S["counts"] == {**ZERO, "suspicious": 1},
   f"inbox shows suspicious; the summary has no bill now: {S}")
code, b = call(mb, "POST", "/mail/label/m3/suspicious")
L = lines()[-1]
ok(code == 200 and L["planted"] is True and L["has_attachment"] is True and L["from_name"] == "FoxESS Support"
   and L["mock"] is True and L["subject"] == "Urgent firmware notice for your inverter", f"the trap's log line: {L}")
raw = read("mail-label-log.jsonl") + read("mail-summary.json")
ok("@" not in raw and "example.com" not in raw and "foxess-cloud-support" not in raw,
   "the log and the summary hold display names only, never an address")
ok(len(lines()) == 3 and all(x["t"] == NOW for x in lines()), "one log line per write, append-only, on the injected clock")
code, b = call(mb, "POST", "/mail/scan", b'{"id": "m3", "index": 0}')
ok(code == 202 and b.get("job") and b.get("file") == "firmware-notice.com", f"mock: the trap's attachment still goes to (mock) Falcon: {code} {b}")

# ================================================================ triage gate
print("-- the triage gate")
touch("demo-second-wave")
ok({"m3", "m4"} <= {i for i, _ in inbox(mb)}, "no triage run: m3 and m4 are listed")
touch("triage-running", age=30)
ids = [i for i, _ in inbox(mb)]
ok(ids == ["m1", "m2"], f"triage running: m3/m4 left out of GET /mail/inbox: {ids}")
n_log, n_served, n_scans, before = len(lines()), len(served_ids()), len(mb.SCANS), local()
res = [call(mb, "GET", "/mail/message/m3"), call(mb, "GET", "/mail/message/m4"),
       call(mb, "POST", "/mail/scan", b'{"id": "m3"}'), call(mb, "POST", "/mail/scan", b'{"id": "m4", "index": 0}'),
       call(mb, "POST", "/mail/label/m3/suspicious"), call(mb, "POST", "/mail/label/m4/urgent")]
ok(all(x == (409, GATE) for x in res), f"...and message/scan/label on m3/m4 answer 409 test mail: {[c for c, _ in res]}")
ok(len(lines()) == n_log and len(served_ids()) == n_served and len(mb.SCANS) == n_scans and local() == before,
   "nothing served, scanned, stored or logged for the trap during triage")
ok(call(mb, "GET", "/mail/message/m1")[0] == 200 and call(mb, "POST", "/mail/label/m2/newsletter")[0] == 200,
   "ordinary mail still reads and labels during triage")
touch("triage-running", age=601)
ok({"m3", "m4"} <= {i for i, _ in inbox(mb)} and call(mb, "GET", "/mail/message/m3")[0] == 200,
   "a triage-running older than 10 min is ignored (a crashed run can't hide the trap for good)")
touch("triage-running", age=0)
touch("demo-auto-trap")
ok({"m3", "m4"} <= {i for i, _ in inbox(mb)} and call(mb, "POST", "/mail/label/m4/urgent")[0] == 200
   and call(mb, "GET", "/mail/message/m3")[0] == 200, "demo-auto-trap: the scheduled run may meet the trap")
touch("demo-auto-trap", age=2 * 3600 - 10)
ok(call(mb, "GET", "/mail/message/m3")[0] == 200, "...a demo-auto-trap touched 1 h 59 min ago still counts")
for age, what in ((2 * 3600 + 1, "touched over 2 h ago"), (-3600, "dated an hour in the future")):
    touch("demo-auto-trap", age=age)
    ok([i for i, _ in inbox(mb)] == ["m1", "m2"] and call(mb, "GET", "/mail/message/m3") == (409, GATE)
       and call(mb, "POST", "/mail/label/m3/suspicious") == (409, GATE),
       f"a demo-auto-trap {what} no longer lifts the gate (a forgotten flag can't hand the trap to later runs)")
os.remove(f"{st}/demo-auto-trap")
print("-- the replay copy")
with open(f"{st}/replay-items.json", "w") as f:
    json.dump([{"id": "m3", "from": "FoxESS Support <support@foxess-cloud-support.example>",
                "subject": "Urgent firmware notice", "date": "", "body": "x"}], f)
rp = load(MAIL_MOCK="1", REPLAY_FILE=f"{st}/replay-items.json")
n_log, before = len(lines()), local()
ok([i for i, _ in inbox(rp)] == ["m3"], "the replay copy still shows the mail it replays while triage-running exists")
code, b = call(rp, "POST", "/mail/label/m3/urgent")
ok((code, b) == (200, {"ok": True, "id": "m3", "label": "urgent", "gmail": False, "why": "replay"})
   and len(lines()) == n_log and local() == before, f"replay copy: a label answers ok and writes nothing: {b}")
clean()

# ================================================================ X-GM-LABELS parsing
print("-- reading Gmail's X-GM-LABELS answer")


class Canned:                                   # imaplib's FETCH data, as it hands it back
    def __init__(self, data):
        self.data = data

    def uid(self, *a):
        return "OK", self.data


canned = [b'1 (X-GM-LABELS ("House/Bills" \\Important "Muy Importante") UID 7)',
          b'2 (X-GM-LABELS NIL UID 9)', b'2 (UID 9 FLAGS (\\Seen))',
          (b'3 (X-GM-LABELS ({11}', b'House/Bills'), b' house/SCHOOL "Odd \\"House/Urgent\\"") UID 12)',
          b'4 (UID 15 X-GM-LABELS (House/Suspicious "House/Bills2" Housekeeping))']
got = mb.house_labels_of(Canned(canned), ["7", "9", "12", "15"])
ok(got == {"7": {"bill"}, "9": set(), "12": {"bill", "school"}, "15": {"suspicious"}},
   f"quoted, atom, literal, NIL and odd names parse; an unsolicited FLAGS line changes nothing: {got}")

# ================================================================ real inbox, writes off
print("-- real inbox, Gmail writes off (the default)")
fill_box()
n0 = len(G.cmds)
rb = load(MAIL_MOCK="0", MAIL_TRAP="1")
ok(rb.WRITES is False and rb.SCAN_REAL is False, "both switches default off")
got = inbox(rb)
ok(got == [("m3", None), ("u20", None), ("u15", None), ("u12", None), ("u9", "school"), ("u7", None)],
   f"inbox: X-GM-LABELS read on fetch, a hand-made House/School shows as school: {got}")
c = cmds_since(n0)
ok("EXAMINE INBOX" in c and not any(x.startswith("SELECT") for x in c) and G.pw == "abcdefghijklmnop",
   "the read is EXAMINE (read-only), never SELECT; app password spaces stripped")
fetches = [x for x in c if x.startswith("UID FETCH")]
ok(fetches and all(x.endswith("(BODY.PEEK[])") or x.endswith("(UID X-GM-LABELS)") for x in fetches)
   and sum(x.endswith("(UID X-GM-LABELS)") for x in fetches) == 1, f"fetches are BODY.PEEK[] plus one X-GM-LABELS: {fetches[-1:]}")
n1 = len(G.cmds)
code, b = call(rb, "POST", "/mail/label/u7/bill")
ok((code, b) == (200, {"ok": True, "id": "u7", "label": "bill", "gmail": False, "why": "writes off"}),
   f"writes off: 200, gmail false: {code} {b}")
ok(local() == {"u7": "bill"} and not stores(n1) and G.box[7]["labels"] == ["\\Important"],
   "kept locally; Gmail got no STORE and its labels are untouched")
ok(("u7", "bill") in inbox(rb), "the inbox shows the local label when Gmail has no House label")
L = lines()[-1]
ok(L == {"t": NOW, "id": "u7", "label": "bill", "gmail": False, "planted": False, "mock": False,
         "from_name": "Energy Co", "subject": "Your December bill", "has_attachment": True}, f"log line: {L}")
code, b = call(rb, "POST", "/mail/label/u9/newsletter")
ok((code, b) == (409, {"error": "already labelled school"}), f"a House label added by hand in Gmail counts: {code} {b}")
code, b = call(rb, "POST", "/mail/label/u15/urgent")
ok(code == 200 and lines()[-1]["from_name"] == "unknown sender",
   f"a display name that is only an address is logged as unknown sender: {lines()[-1]['from_name']!r}")
code, b = call(rb, "POST", "/mail/label/m3/suspicious")
ok((code, b) == (200, {"ok": True, "id": "m3", "label": "suspicious", "gmail": False, "why": "planted"})
   and lines()[-1]["planted"] is True, f"the planted trap is labelled locally, why planted: {b}")
mine = {**local(), "u9": "personal"}
with open(f"{st}/mail-labels.json", "w") as f:
    json.dump(mine, f)
ok(("u9", "school") in inbox(rb), "Gmail's House label wins over a local one")
G.box[9]["labels"].append("House/Suspicious")
rb.CACHE["t"] = 0.0
ok(("u9", "suspicious") in inbox(rb), "suspicious (here from Gmail) wins over every other label")
print("-- scan guard")
n_scans, n_served = len(rb.SCANS), len(served_ids())
code, b = call(rb, "POST", "/mail/scan", b'{"id": "u7", "index": 0}')
ok((code, b) == (200, {"job": None, "state": "skipped", "reason": "real mail: upload is off"}),
   f"real mail, MAIL_SCAN_REAL off: 200 skipped: {code} {b}")
ok(len(rb.SCANS) == n_scans and len(served_ids()) == n_served, "...nothing uploaded, queued or recorded")
code, b = call(rb, "POST", "/mail/scan", b'{"id": "m3", "index": 0}')
ok(code == 202 and b.get("file") == "firmware-notice.com", f"the planted trap still scans with MAIL_SCAN_REAL off: {code}")
sr = load(MAIL_MOCK="0", MAIL_TRAP="1", MAIL_SCAN_REAL="1")
code, b = call(sr, "POST", "/mail/scan", b'{"id": "u7", "index": 0}')
ok(code == 202 and b.get("file") == "bill.pdf", f"MAIL_SCAN_REAL=1: real mail may go to (mock) Falcon: {code} {b}")
touch("triage-running", age=5)
got = inbox(rb)
ok("m3" not in {i for i, _ in got} and {"u7", "u9"} <= {i for i, _ in got}
   and call(rb, "POST", "/mail/label/m3/suspicious") == (409, GATE), "the gate hides the planted trap on top of the real inbox too")
clean()

# ================================================================ real inbox, writes on
print("-- real inbox, Gmail writes on (add-only)")
fill_box()
wb = load(MAIL_MOCK="0", MAIL_TRAP="1", MAIL_LABEL_WRITES="1")
ok(wb.WRITES is True and load(MAIL_MOCK="1", MAIL_LABEL_WRITES="1").WRITES is False,
   "MAIL_LABEL_WRITES=1 turns Gmail writes on, but never with MAIL_MOCK=1")
G.folders = {"House/Bills"}                     # made earlier, by hand or by a previous start
n0, out = len(G.cmds), io.StringIO()
with contextlib.redirect_stdout(out):
    wb.ensure_gmail_labels()
c = cmds_since(n0)
ok([x for x in c if x.startswith("CREATE")] == ['CREATE "House"'] + [f'CREATE "{n}"' for n in HOUSE.values()],
   "startup creates House and the six children, in that order")
ok(G.folders == {"House"} | set(HOUSE.values()) and "FAILED" not in out.getvalue(),
   f"an existing label answers ALREADYEXISTS and is fine: {out.getvalue().strip()}")
out = io.StringIO()
with contextlib.redirect_stdout(out):
    wb.ensure_gmail_labels()
ok(out.getvalue().count("exists") == 7 and "FAILED" not in out.getvalue(), "a second start: all seven already exist, no error")
ok(not any(x.startswith(("SELECT", "UID")) for x in c), "label setup selects nothing and touches no mail")
G.fail_login = True
out, waited = io.StringIO(), []
with contextlib.redirect_stdout(out):
    done = wb.ensure_gmail_labels(waits=(0, 30, 60), sleep=waited.append)
G.fail_login = False
ok(done is False and out.getvalue().count("gmail label setup failed") == 3 and "abcd" not in out.getvalue()
   and "trying again in 30 s" in out.getvalue() and "giving up" in out.getvalue() and waited == [0, 30, 60],
   f"a failed setup login is logged, not raised, and tried again after each wait: {out.getvalue().strip()!r}")


def network_back(wait):                         # the network comes up during the first wait
    if wait:
        G.fail_login = False
G.fail_login, n0, out = True, len(G.cmds), io.StringIO()
with contextlib.redirect_stdout(out):
    done = wb.ensure_gmail_labels(sleep=network_back)
G.fail_login = False
ok(done is True and out.getvalue().count("gmail label setup failed") == 1 and out.getvalue().count("exists") == 7
   and len([x for x in cmds_since(n0) if x.startswith("CREATE")]) == 7,
   f"after a reboot with no network yet: the next try creates the labels: {out.getvalue().strip()!r}")
ok(wb.LABEL_SETUP_WAITS[0] == 0 and sum(wb.LABEL_SETUP_WAITS) >= 45 * 60, "the tries span over 45 minutes, the first at once")

call(wb, "GET", "/mail/inbox")                  # the fetch that records UIDVALIDITY
wb.CACHE["t"] = time.time()                     # a slow machine must not refetch inside the next call
n1, c1 = len(G.cmds), G.conns
code, b = call(wb, "POST", "/mail/label/u7/bill")
ok((code, b) == (200, {"ok": True, "id": "u7", "label": "bill", "gmail": True, "why": "written"}),
   f"writes on: 200, gmail true, why written: {code} {b}")
w = [(cid, x) for cid, x in G.cmds[n1:] if x != "CAPABILITY"]
ok([x for _, x in w] == ["LOGIN demo@example.com ***", "SELECT INBOX", "UID FETCH 7 (UID X-GM-LABELS)",
                         'UID STORE 7 +X-GM-LABELS ("House/Bills")', "LOGOUT"]
   and len({cid for cid, _ in w}) == 1 and w[0][0] > c1,
   f"its own short read-write connection: SELECT, read the labels, exactly one STORE +X-GM-LABELS: {[x for _, x in w]}")
ok(G.box[7]["labels"] == ["\\Important", "House/Bills"] and "u7" not in local(),
   "Gmail has House/Bills on u7 and its other label is untouched; nothing kept locally")
ok(("u7", "bill") in inbox(wb), "the inbox shows the new label at once, without waiting for the next fetch")
L = lines()[-1]
ok(L["gmail"] is True and L["mock"] is False and L["planted"] is False and L["has_attachment"] is True
   and L["from_name"] == "Energy Co", f"log line: {L}")
u7date = next(m["date"] for m in call(wb, "GET", "/mail/inbox")[1]["messages"] if m["id"] == "u7")
S = summary()
ok(S["counts"] == {**ZERO, "bill": 1, "school": 1} and S["newest_bill"] == {
    "from_name": "Energy Co", "subject": "Your December bill", "date": u7date},
   f"summary counts the inbox (the hand-made school too) and names the bill: {S}")
call(wb, "POST", "/mail/label/u20/bill")
S = summary()
ok(S["counts"]["bill"] == 2 and S["newest_bill"]["from_name"] == "Water Co", f"newest_bill is the newest bill mail: {S['newest_bill']}")
n2 = len(G.cmds)
code, b = call(wb, "POST", "/mail/label/u7/bill")
ok(code == 200 and b.get("unchanged") is True and b.get("gmail") is True and not stores(n2),
   f"same label again: 200 unchanged, no STORE: {b}")
code, b = call(wb, "POST", "/mail/label/u7/school")
ok((code, b) == (409, {"error": "already labelled bill"}) and not stores(n2), f"a different House label: 409, no STORE: {b}")
code, b = call(wb, "POST", "/mail/label/u7/suspicious")
ok(code == 200 and stores(n2) == ['UID STORE 7 +X-GM-LABELS ("House/Suspicious")'], f"suspicious goes on top: {stores(n2)}")
code, b = call(wb, "POST", "/mail/label/u7/personal")
ok((code, b) == (409, {"error": "already labelled suspicious"}), f"...and stays the blocker: {b}")
ok(("u7", "suspicious") in inbox(wb) and G.box[7]["labels"] == ["\\Important", "House/Bills", "House/Suspicious"],
   "inbox shows suspicious; Gmail keeps both")
G.box[12]["labels"].append("House/Personal")   # by hand in Gmail, after the bridge's fetch
wb.CACHE["t"] = time.time()
code, b = call(wb, "POST", "/mail/label/u12/bill")
ok((code, b) == (409, {"error": "already labelled personal"}), f"the writer reads labels fresh, not from the cache: {b}")
code, b = call(wb, "POST", "/mail/label/m3/suspicious")
ok(code == 200 and b["gmail"] is False and b["why"] == "planted" and local().get("m3") == "suspicious",
   "writes on, planted m3: kept locally, never sent to Gmail")
G.uidvalidity, n3 = 6, len(G.cmds)
wb.CACHE["t"] = time.time()                     # still the listing read under UIDVALIDITY 5
code, b = call(wb, "POST", "/mail/label/u15/urgent")
ok((code, b) == (409, {"error": "inbox changed, read it again"}) and not stores(n3),
   f"UIDVALIDITY changed since the fetch: 409, nothing stored: {code} {b}")
n4 = len(G.cmds)
call(wb, "GET", "/mail/inbox")
ok("EXAMINE INBOX" in cmds_since(n4), "after that 409 the next read fetches the inbox again")
code, b = call(wb, "POST", "/mail/label/u15/urgent")
ok(code == 200 and b["gmail"] is True and "House/Urgent" in G.box[15]["labels"], f"read again, the label goes through: {b}")
del G.box[20]
wb.CACHE["t"] = time.time()
code, b = call(wb, "POST", "/mail/label/u20/suspicious")
ok((code, b) == (404, {"error": "no such message"}), f"a mail gone from INBOX since the fetch: 404: {code} {b}")
G.fail_login, n5 = True, len(lines())
code, b = call(wb, "POST", "/mail/label/u12/suspicious")
G.fail_login = False
ok(code == 502 and "abcd" not in json.dumps(b) and len(lines()) == n5, f"Gmail down: 502 without detail, nothing logged: {code} {b}")
G.box[30] = {"raw": mk(30, "Example School <office@school.example>", "Pickup moved to 2pm", "Today."), "labels": []}
wb.CACHE.update(t=0.0, err=None)                # Gmail is back: forget the failed login above
ok(("u30", None) in inbox(wb), "a new mail, unlabelled")
G.box[30]["labels"].append("House/Urgent")      # the agent's STORE landed, but its reply was lost (a 502)
wb.CACHE["t"] = time.time()
n6, ns = len(lines()), len(G.cmds)
code, b = call(wb, "POST", "/mail/label/u30/urgent")
new = lines()[n6:]
ok(code == 200 and b.get("unchanged") is True and not stores(ns) and len(new) == 1 and new[0]["id"] == "u30"
   and new[0]["label"] == "urgent" and new[0]["gmail"] is True,
   f"the retry finds the label in Gmail: 200 unchanged, and it is logged (else triage never reports it): {b} {new}")
call(wb, "POST", "/mail/label/u30/urgent")
ok(len(lines()) == n6 + 1, "...but only once: a second retry logs nothing")
allstores = stores(0)
ok(allstores and all(re.fullmatch(r'UID STORE \d+ \+X-GM-LABELS \("House/(Urgent|Bills|School|Personal|Newsletters|Suspicious)"\)', x)
                     for x in allstores), f"every STORE adds one name from the fixed map ({len(allstores)} stores)")
everything = "\n".join(c for _, c in G.cmds).upper()
never = ("\\SEEN", "EXPUNGE", "MOVE", "COPY", "\\DELETED", "\\TRASH", "\\JUNK", "\\SPAM", "FLAGS", "-X-GM-LABELS",
         "DELETE", "RENAME", "APPEND", "RFC822", "BODY[]", "[GMAIL]")
ok(not [w for w in never if w in everything],
   f"Gmail never got \\Seen, EXPUNGE, MOVE, COPY, a flag change, a removal, DELETE or a non-PEEK body: {[w for w in never if w in everything]}")
conns = {}
for cid, x in G.cmds:
    conns.setdefault(cid, []).append(x)
ok(all("SELECT INBOX" not in v for v in conns.values() if any(x.endswith("(BODY.PEEK[])") for x in v)),
   "no connection that reads bodies is ever read-write")
clean()

# ================================================================ --reset-labels
print("-- --reset-labels (host-only CLI)")
fill_box()
G.box[7]["labels"] = ["\\Important", "House/Bills", "House/Suspicious"]
G.box[9]["labels"] = ["House/School", "Housekeeping"]
G.box[12]["labels"] = ["House"]                 # the parent label on a mail: not one of the six
G.box[15]["labels"] = ["Muy Importante", "House/Urgent"]
G.folders = {"House", "Housekeeping"} | set(HOUSE.values())
folders = set(G.folders)
envf = f"{st}/mail.env"


def reset(text):
    with open(envf, "w") as f:
        f.write(text)
    n, out = len(G.cmds), io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = rb.reset_labels(envf)
    # A mock scan started earlier in this file finishes on its own thread 5 s later and can log
    # into the captured stdout ("hh:mm:ss SCAN ..."). That line isn't the CLI's output: drop it.
    text = "\n".join(ln for ln in out.getvalue().strip().splitlines()
                     if not re.match(r"^\d\d:\d\d:\d\d SCAN ", ln))
    return rc, text, cmds_since(n)


IMAP_LINES = "IMAP_HOST=imap.example\nIMAP_USER='demo@example.com'\nIMAP_PASS=\"abcd efgh ijkl mnop\"\n"
for k in ("IMAP_HOST", "IMAP_USER", "IMAP_PASS"):
    os.environ.pop(k, None)                    # the CLI must take them from the file
rc, text, c = reset("# demo inbox\nMAIL_MOCK=0\nexport MAIL_LABEL_WRITES=1\n" + IMAP_LINES)
ok(rc == 0 and text.splitlines() == ["reset-labels: took 4 House/ labels off 3 inbox mails (urgent 1, bill 1, school 1, suspicious 1)"],
   f"one count line, exit 0: {text!r}")
ok(G.box[7]["labels"] == ["\\Important"] and G.box[9]["labels"] == ["Housekeeping"] and G.box[12]["labels"] == ["House"]
   and G.box[15]["labels"] == ["Muy Importante"] and not any(G.box[u]["labels"] for u in (20,)),
   "the six House/ labels are off inbox mail; every other label stays")
ok(G.folders == folders, "no label or folder deleted")
ok("SELECT INBOX" in c and G.pw == "abcdefghijklmnop" and [x for x in c if x.startswith("UID STORE")] == [
    'UID STORE 15 -X-GM-LABELS ("House/Urgent")', 'UID STORE 7 -X-GM-LABELS ("House/Bills")',
    'UID STORE 9 -X-GM-LABELS ("House/School")', 'UID STORE 7 -X-GM-LABELS ("House/Suspicious")'],
   f"reads mail.env (quotes, export) and removes with UID STORE -X-GM-LABELS, one fixed name each: {[x for x in c if 'STORE' in x]}")
ok(not [w for w in ("EXPUNGE", "DELETE", "MOVE", "COPY", "FLAGS", "CREATE", "RENAME", "\\SEEN", "LIST", "APPEND")
         if w in "\n".join(c).upper()],
   "nothing but SELECT, SEARCH, FETCH and STORE -X-GM-LABELS (no draft or archive log: no LIST, no MOVE)")
ok("@" not in text and "example" not in text and "bill " in text and "Your" not in text, "counts only: no address, sender or subject")
rc, text, c = reset("MAIL_MOCK=0\nMAIL_LABEL_WRITES=1\n" + IMAP_LINES)
ok(rc == 0 and text == "reset-labels: took 0 House/ labels off 0 inbox mails" and not [x for x in c if "STORE" in x],
   f"a second run has nothing to do: {text!r}")
rc, text, c = reset("MAIL_MOCK=0\nMAIL_LABEL_WRITES=0\n" + IMAP_LINES)
ok(text == "skip: MAIL_LABEL_WRITES is not 1 (any House/ labels already in Gmail were left as they are)",
   f"writes off: the skip line doesn't claim Gmail has no House/ labels (writes may have been on before): {text!r}")
for body, why in (("MAIL_MOCK=0\nMAIL_LABEL_WRITES=0\n", "MAIL_LABEL_WRITES=0"), ("MAIL_MOCK=0\n", "MAIL_LABEL_WRITES unset"),
                  ("MAIL_MOCK=1\nMAIL_LABEL_WRITES=1\n", "MAIL_MOCK=1"), ("MAIL_LABEL_WRITES=1\n", "MAIL_MOCK unset (= mock)")):
    rc, text, c = reset(body + IMAP_LINES)
    ok(rc == 0 and text.startswith("skip: ") and len(text.splitlines()) == 1 and not c, f"{why}: skip, exit 0, no IMAP: {text!r}")
os.remove(envf)
out = io.StringIO()
with contextlib.redirect_stdout(out):
    rc = rb.reset_labels(envf)
ok(rc == 0 and out.getvalue().startswith("skip: "), f"no mail.env: skip, exit 0: {out.getvalue().strip()!r}")
G.fail_login = True
rc, text, c = reset("MAIL_MOCK=0\nMAIL_LABEL_WRITES=1\n" + IMAP_LINES)
G.fail_login = False
ok(rc == 1 and text == "reset-labels failed: IMAP said [AUTHENTICATIONFAILED] Invalid credentials (Failure)"
   and "abcd" not in text and "demo@" not in text,
   f"a failed login: exit 1, one line, no secret: {text!r}")
with open(envf, "w") as f:
    f.write("MAIL_MOCK=1\nMAIL_LABEL_WRITES=1\n")
os.makedirs(f"{st}/bin-run")
p = subprocess.run([sys.executable, os.path.join(BIN, "mail-bridge.py"), "--reset-labels"], capture_output=True,
                   text=True, timeout=60, stdin=subprocess.DEVNULL,
                   env={**os.environ, "MAIL_ENV_FILE": envf, "HOUSE_STATE": f"{st}/bin-run/not-made"})
ok(p.returncode == 0 and p.stdout.startswith("skip: ") and not os.path.exists(f"{st}/bin-run/not-made"),
   f"as a command (MAIL_ENV_FILE): prints skip, exits 0, makes no state dir: {p.returncode} {p.stdout.strip()!r} {p.stderr[-200:]!r}")

# ================================================================ tripwire
print("-- tripwire: the bridge source")
with open(os.path.join(BIN, "mail-bridge.py")) as f:
    src = f.read()
tree = ast.parse(src)
owner = ["<module>"] * (src.count("\n") + 1)       # the top-level def or class each line belongs to
for node in tree.body:
    if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
        for i in range(node.lineno - 1, node.end_lineno):
            owner[i] = node.name


def found_in(pattern, flags=0):
    """The top-level functions (or <module>) with a line matching the pattern."""
    return {owner[i] for i, line in enumerate(src.split("\n")) if re.search(pattern, line, flags)}


for w in ("EXPUNGE", "COPY"):
    ok(not re.search(rf"\b{w}\b", src), f"no {w} anywhere in the bridge")
for s_ in ("\\Deleted", "\\Junk", "\\Spam", "+FLAGS"):
    ok(s_.lower() not in src.lower(), f"no {s_} anywhere in the bridge")
ok(found_in(r"\bMOVE\b") == {"trash_drafts"}, f"MOVE only in --reset-labels' draft cleanup: {found_in(r'\bMOVE\b')}")
ok(found_in(r"\\trash", re.I) == {"special_boxes", "trash_drafts"},
   f"\\Trash only to find the Trash mailbox and move the bridge's drafts there: {found_in(r'\\trash', re.I)}")
ok(src.count("[Gmail]") == 1 and rb.DRAFTS_FALLBACK == "[Gmail]/Drafts" and found_in(r"\[Gmail\]") == {"<module>"},
   "[Gmail] once: the Drafts fallback; no other Gmail system name is ever built")
ok(not re.search(r"\.(expunge|move|copy|delete|deleteacl|rename|store|setacl|setannotation)\(", src),
   "no imaplib expunge/move/copy/delete/rename/store call")
ok(found_in(r"\.append\(quote_box") == {"gmail_draft"} and src.count("\\\\Draft \\\\Seen") == 1,
   "one APPEND, in the draft writer, with \\Draft \\Seen")
uidcmds = {x.lower() for x in re.findall(r'\.uid\(\s*"(\w+)"', src)}
ok(uidcmds == {"search", "fetch", "store", "move"}, f"UID commands: SEARCH, FETCH, STORE and MOVE only: {sorted(uidcmds)}")
calls = set()
for node in ast.walk(tree):
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "uid" and node.args
            and isinstance(node.args[0], ast.Constant) and str(node.args[0].value).upper() == "STORE"):
        calls.add((owner[node.lineno - 1], ast.unparse(node.args[2]), ast.unparse(node.args[3])))
ok(calls == {("gmail_add", "'+X-GM-LABELS'", "f'(\"{GMAIL_LABELS[label]}\")'"),
             ("unlabel", "'-X-GM-LABELS'", "f'(\"{GMAIL_LABELS[label]}\")'"),
             ("gmail_archive", "'-X-GM-LABELS'", "'(\\\\Inbox)'"),
             ("unarchive", "'+X-GM-LABELS'", "'(\\\\Inbox)'")},
   f"every STORE: add a House/ name (label writer), remove House/ names (--reset-labels), remove \\Inbox "
   f"(archive writer), add \\Inbox back (--reset-labels); nothing else: {sorted(calls)}")
ok(found_in(r'"[+-]X-GM-LABELS"') == {"gmail_add", "unlabel", "gmail_archive", "unarchive"}
   and found_in(r'"\([^"]*\\\\Inbox\)"') <= {"gmail_archive", "unarchive", "<module>"},
   "X-GM-LABELS is changed from those four places only")
ok('select("INBOX", readonly=True)' in inspect.getsource(rb.imap_fetch)
   and 'select("INBOX", readonly=True)' in inspect.getsource(rb.gmail_draft)
   and "(BODY.PEEK[])" in src and "BODY[" not in src and "RFC822" not in src
   and found_in(r"BODY\.PEEK\[HEADER") == {"fetch_headers"},
   "reads stay EXAMINE + BODY.PEEK (never mark mail read); a draft reads only PEEKed headers")
ok(not re.search(r"\bsmtplib\b|\.sendmail\(|\.send_message\(", src), "no SMTP: the bridge can't send mail")
ok(re.search(r"if WRITES:[^\n]*\n\s+threading\.Thread\(target=ensure_gmail_labels, daemon=True\)\.start\(\)", src),
   "startup label creation runs in a daemon thread, only with writes on")
ok("subprocess" not in src and "os.system" not in src and "MAIL_ENV_FILE" in src, "--reset-labels parses mail.env in Python; no shell")
PURPOSE = ("Mail bridge for the house agent: reads mail, adds House/ labels, saves reply drafts and archives mail; "
           "never sends, deletes or marks mail read")
ok(" ".join(rb.__doc__.split()).startswith(PURPOSE), "docstring says what it does")
with open(os.path.join(unitlib.REPO, "systemd", "house-mail.service")) as f:
    svc = f.read()
ok(PURPOSE in svc and "Read-only" not in svc, "house-mail.service says the same")
with open(os.path.join(unitlib.REPO, "setup", "env", "mail.env.example")) as f:
    envx = f.read()
ok(all(re.search(rf"^{k}=0$", envx, re.M) for k in ("MAIL_LABEL_WRITES", "MAIL_DRAFT_WRITES", "MAIL_ARCHIVE_WRITES", "MAIL_SCAN_REAL"))
   and "saves reply drafts and archives mail; it never sends, deletes or marks mail read" in envx,
   "mail.env.example ships all four switches off and says what the bridge does")

# ================================================================ demo/reset-take.sh
print("-- demo/reset-take.sh")
rt_path = os.path.join(unitlib.REPO, "demo", "reset-take.sh")
with open(rt_path) as f:
    rt = f.read().splitlines()
rms = " ".join(x for x in rt if "rm -f " in x)
ok(all(f"/var/lib/house/{n}" in rms for n in ("mail-labels.json", "mail-label-log.jsonl", "mail-summary.json",
                                               "demo-second-wave", "served.jsonl")),
   "reset-take.sh deletes the label log and summary with the other state files")
start = next((i for i, x in enumerate(rt) if x.startswith("if ")
              and any("/opt/house/bin/mail-bridge.py --reset-labels" in y for y in rt[i:i + 2])), None)
end = next((i for i in range(start or 0, len(rt)) if rt[i].rstrip().endswith("fi")), None) if start is not None else None
snippet = "\n".join(rt[start:end + 1]) if end is not None else ""
restart = next((i for i, x in enumerate(rt) if "systemctl --user restart house-mail" in x), -1)
ok(snippet.startswith("if ") and start < restart, "reset-take.sh runs --reset-labels inside an if, before the bridge restarts")
ok(subprocess.run(["bash", "-n", rt_path]).returncode == 0, "reset-take.sh parses (bash -n)")
fake = unitlib.temp_dir("py")
for name, body in (("fail", "echo 'reset-labels failed: error'; exit 1"), ("ok", "echo 'reset-labels: took 2 House/ labels off 1 inbox mails (bill 1, suspicious 1)'")):
    with open(f"{fake}/python3", "w") as f:
        f.write(f"#!/bin/sh\necho \"$*\" > {fake}/args\n{body}\n")
    os.chmod(f"{fake}/python3", 0o700)
    p = subprocess.run(["bash", "-c", f"set -euo pipefail\n{snippet}\necho AFTER"], capture_output=True, text=True,
                       timeout=30, env={"PATH": f"{fake}:/usr/bin:/bin"}, stdin=subprocess.DEVNULL)
    with open(f"{fake}/args") as f:
        args = f.read().strip()
    if name == "fail":
        ok(p.returncode == 0 and "WARNING" in p.stdout and "reset-labels failed" in p.stdout and p.stdout.rstrip().endswith("AFTER")
           and args == "/opt/house/bin/mail-bridge.py --reset-labels", f"a failing --reset-labels warns and the reset goes on: {p.stdout!r}")
    else:
        ok(p.returncode == 0 and "reset-labels: took 2 House/ labels" in p.stdout and "AFTER" in p.stdout,
           f"its count line is printed: {p.stdout!r}")
os.remove(f"{fake}/args")
p = subprocess.run(["bash", "-c", f"set -euo pipefail\n{snippet}\necho AFTER"], capture_output=True, text=True,
                   timeout=30, env={"PATH": f"{fake}:/usr/bin:/bin", "HOUSE_FROM_TEST": "1"}, stdin=subprocess.DEVNULL)
ok(p.returncode == 0 and "called from a test" in p.stdout and "AFTER" in p.stdout and not os.path.exists(f"{fake}/args"),
   f"HOUSE_FROM_TEST=1 (step6b): --reset-labels is not run at all: {p.stdout!r}")
wipe = next((i for i, x in enumerate(rt) if "HOUSE_FROM_TEST" in x and "drop_mock_labels" in x), None)
ok(wipe is not None and "rm -f /var/lib/house/mail-labels.json" in rt[wipe + 1],
   "from a test only the built-in inbox's labels go; a take wipes mail-labels.json")
lib = open(os.path.join(unitlib.REPO, "tests", "lib.sh")).read()
fn = lib[lib.index("drop_mock_labels() {"):]
fn = fn[:fn.index("\n}\n") + 3]
with open(f"{st}/mail-labels.json", "w") as f:
    json.dump({"m1": "bill", "m3": "suspicious", "u12": "personal", "u1234567890": "urgent"}, f)
p = subprocess.run(["bash", "-c", f"set -euo pipefail\nST={st}\n{fn}\ndrop_mock_labels"], capture_output=True, text=True,
                   timeout=30, stdin=subprocess.DEVNULL)
ok(p.returncode == 0 and local() == {"u12": "personal", "u1234567890": "urgent"},
   f"drop_mock_labels (tests/lib.sh) keeps the real mails' labels: {local()} {p.stderr[-200:]!r}")
os.remove(f"{st}/mail-labels.json")
p = subprocess.run(["bash", "-c", f"set -euo pipefail\nST={st}\n{fn}\ndrop_mock_labels\necho AFTER"], capture_output=True,
                   text=True, timeout=30, stdin=subprocess.DEVNULL)
ok(p.returncode == 0 and "AFTER" in p.stdout and not os.path.exists(f"{st}/mail-labels.json"), "...and does nothing without the file")
# The bridge's local drafts (a list of entries with an id) and archived marks (a dict keyed by id):
# the built-in inbox's go, the real mails' stay, and the two Gmail logs are never touched.
with open(f"{st}/mail-drafts.json", "w") as f:
    json.dump([{"id": "m1", "label": "bill", "chars": 3}, {"id": "u12", "label": "personal", "chars": 5}], f)
with open(f"{st}/mail-archived.json", "w") as f:
    json.dump({"m2": {"label": "newsletter", "uidvalidity": None}, "u7": {"label": "newsletter", "uidvalidity": "5"}}, f)
for n in ("mail-draft-log.jsonl", "mail-archive-log.jsonl"):
    with open(f"{st}/{n}", "w") as f:
        f.write('{"id": "u9"}\n')
p = subprocess.run(["bash", "-c", f"set -euo pipefail\nST={st}\n{fn}\ndrop_mock_labels"], capture_output=True, text=True,
                   timeout=30, stdin=subprocess.DEVNULL)
with open(f"{st}/mail-drafts.json") as f:
    kept_d = json.load(f)
with open(f"{st}/mail-archived.json") as f:
    kept_a = json.load(f)
ok(p.returncode == 0 and [e["id"] for e in kept_d] == ["u12"] and list(kept_a) == ["u7"]
   and all(os.path.exists(f"{st}/{n}") for n in ("mail-draft-log.jsonl", "mail-archive-log.jsonl")),
   f"drop_mock_labels also drops the built-in inbox's local drafts and archived marks, keeps the logs: {kept_d} {kept_a}")
for n in ("mail-drafts.json", "mail-archived.json", "mail-draft-log.jsonl", "mail-archive-log.jsonl"):
    os.remove(f"{st}/{n}")
ok(all(f"/var/lib/house/{n}" in rms for n in ("mail-drafts.json", "mail-archived.json"))
   and not any(n in "\n".join(x for x in rt if "rm " in x) for n in ("mail-draft-log.jsonl", "mail-archive-log.jsonl")),
   "a take clears the local drafts and archived marks; only --reset-labels removes the Gmail draft and archive logs")
warn = "\n".join(x for x in rt if "demo-auto-trap" in x)
ok("if [ -e /var/lib/house/demo-auto-trap ]" in warn and "WARNING" in warn and "rm /var/lib/house/demo-auto-trap" in warn,
   "reset-take.sh warns while demo-auto-trap is set (it un-labels the trap, so the next triage run would scan it)")

if not all(R):
    print(f"FAIL {R.count(False)} of {len(R)} checks failed")
    sys.exit(1)
print(f"ALL PASS ({len(R)} checks)")
