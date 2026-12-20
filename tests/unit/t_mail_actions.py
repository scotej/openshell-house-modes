"""Reply drafts and archiving in mail-bridge.py: POST /mail/draft/<id>/<label>, POST
/mail/archive/<id>/<label>, the notes kept on this machine, the Gmail writers, and what the
host-only --reset-labels CLI undoes.
usage: python3 tests/unit/t_mail_actions.py [bin dir]       (default: the repo's bin/)

A fake Gmail on 127.0.0.1 (a scratch port) speaks IMAP on the wire to the real imaplib, with
folders that work like Gmail's: INBOX is the mail carrying \\Inbox, All Mail holds everything but
Trash, and each folder numbers its own UIDs, so an archived mail leaves INBOX and its UID with it.
Every command is recorded. imaplib.IMAP4_SSL is swapped for a plain IMAP4 to that port: nothing
reaches a mail server, and the network guard in unitlib refuses anything else. HTTP goes through
the bridge's handler over a socketpair. State is a temp dir; the bridge's clock is fixed."""
import ast, contextlib, email, email.policy, imaplib, importlib.util, io, json, os, re, socketserver, sys, threading, time
sys.dont_write_bytecode = True                 # no __pycache__ in tests/unit or bin/
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unitlib

BIN = unitlib.setup("t_mail_actions")
st = unitlib.STATE
NOW = 1797640000.0                             # the bridge's clock in every check
IDS = r"(u[1-9][0-9]{0,9}|m[1-9])"
SIX = r"(urgent|bill|school|personal|newsletter|suspicious)"
DRAFT_RE = r"^/mail/draft/(u[1-9][0-9]{0,9}|m[1-9])/(urgent|bill|school|personal|newsletter|suspicious)$"
ARCHIVE_RE = r"^/mail/archive/(u[1-9][0-9]{0,9}|m[1-9])/(urgent|bill|school|personal|newsletter|suspicious)$"
GATE = {"error": "test mail: not part of scheduled triage"}
NOT_FOUND = {"error": "not found"}
NO_MSG = {"error": "no such message"}
ME = "demo@example.com"                        # the IMAP login: the demo inbox's own address
R = []


def ok(cond, msg):
    R.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + msg, flush=True)


# ---------------------------------------------------------------- a fake Gmail, on the wire
KEYS = ("inbox", "all", "drafts", "trash")
NAME = re.compile(r'"((?:[^"\\]|\\.)*)"|([^\s()"]+)')


def words(s):
    return [re.sub(r"\\(.)", r"\1", q.group(1)) if q.group(1) is not None else q.group(2) for q in NAME.finditer(s)]


def header_lines(raw):
    head = re.split(rb"\r?\n\r?\n", raw, maxsplit=1)[0]
    out = []
    for line in re.split(rb"\r?\n", head):
        if line[:1] in (b" ", b"\t") and out:
            out[-1] += b"\r\n" + line
        elif line:
            out.append(line)
    return out


def field(h):
    return h.split(b":", 1)[0].strip().decode("ascii", "replace").upper()


class Gmail:
    """Mail by X-GM-MSGID; folders are views with their own UIDs, like Gmail's."""
    def __init__(self):
        self.lock = threading.Lock()
        self.reset()

    def reset(self):
        self.msgs, self.cmds, self.appended, self.conns = {}, [], [], 0
        self.names = {"inbox": "INBOX", "all": "[Gmail]/All Mail", "drafts": "[Gmail]/Drafts", "trash": "[Gmail]/Trash"}
        self.uv = {"inbox": 5, "all": 11, "drafts": 17, "trash": 23}
        self.maps = {k: {} for k in KEYS}
        self.next_uid = {k: 1 for k in KEYS}
        self.next_gmid = 1600000000000000001
        self.special = True                    # LIST shows the special-use flags
        self.fail_login = self.uid_last = False
        self.lose = self.refuse = None         # "STORE", "APPEND": reply lost after the write / NO
        self.blind = set()                     # header names a SEARCH HEADER misses (index lag)
        self.hook = None                       # called with (command, args) before each command

    def member(self, key, m):
        return {"inbox": m["where"] == "mail" and "\\Inbox" in m["labels"],
                "all": m["where"] in ("mail", "drafts"), "drafts": m["where"] == "drafts",
                "trash": m["where"] == "trash"}[key]

    def sync(self):                            # a mail that leaves a folder loses its UID there
        for k in KEYS:
            mp = self.maps[k]
            for uid in [u for u, g in mp.items() if not self.member(k, self.msgs[g])]:
                del mp[uid]
            have = set(mp.values())
            for g in sorted(self.msgs):
                if g not in have and self.member(k, self.msgs[g]):
                    mp[self.next_uid[k]] = g
                    self.next_uid[k] += 1

    def add(self, headers, labels, inbox_uid=None, where="mail", body="Hello."):
        raw = ("\r\n".join(f"{k}: {v}" for k, v in headers) + "\r\n\r\n" + body + "\r\n").encode()
        g = self.next_gmid
        self.next_gmid += 1
        self.msgs[g] = {"raw": raw, "labels": list(labels), "where": where, "flags": set()}
        if inbox_uid:
            self.maps["inbox"][inbox_uid] = g
            self.next_uid["inbox"] = max(self.next_uid["inbox"], inbox_uid + 1)
        self.sync()
        return g

    def key_of(self, name):
        return next((k for k, v in self.names.items() if v == name or (k == "inbox" and name.upper() == "INBOX")), None)

    def by_inbox(self, uid):
        return self.msgs[self.maps["inbox"][uid]]

    def gmid_of(self, key, uid):
        return self.maps[key].get(uid)

    def uid_in(self, key, gmid):
        return next((u for u, g in self.maps[key].items() if g == gmid), None)

    def wire(self, name):
        return name if name.startswith("\\") else '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'

    def labels_of(self, g, sel):               # Gmail leaves out the selected folder's own label
        own = {"inbox": "\\Inbox", "drafts": "\\Draft"}.get(sel)
        return "(" + " ".join(self.wire(n) for n in self.msgs[g]["labels"] if n != own) + ")"


G = Gmail()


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
        self.sel = self.mode = None
        self.put("* OK fake Gmail ready")
        while True:
            raw = self.rfile.readline()
            if not raw:
                return
            tag, _, rest = raw.decode().rstrip("\r\n").partition(" ")
            cmd, _, args = rest.partition(" ")
            cmd = cmd.upper()
            if cmd == "LOGIN":
                rest = f"LOGIN {args.partition(' ')[0]} ***"
            with G.lock:
                G.cmds.append((cid, rest))
                if G.hook:
                    G.hook(cmd, args)
                G.sync()
                reply = self.command(tag, cmd, args)
                G.sync()
                lose = G.lose is not None and G.lose == (args.partition(" ")[0].upper() if cmd == "UID" else cmd)
                if lose:
                    G.lose = None
            if lose:
                return                         # written, but the reply never arrives: the connection drops
            if reply:
                self.put(f"{tag} {reply}")
            if cmd == "LOGOUT":
                return

    def command(self, tag, cmd, args):
        if G.refuse is not None and G.refuse == (args.partition(" ")[0].upper() if cmd == "UID" else cmd):
            return "NO [CANNOT] refused by this fake"
        if cmd == "CAPABILITY":
            self.put("* CAPABILITY IMAP4rev1 X-GM-EXT-1 UIDPLUS MOVE")
            return "OK done"
        if cmd == "LOGIN":
            return "NO [AUTHENTICATIONFAILED] Invalid credentials (Failure)" if G.fail_login else "OK logged in"
        if cmd in ("SELECT", "EXAMINE"):
            key = G.key_of(words(args)[0]) if args else None
            if not key:
                return "NO [NONEXISTENT] Unknown Mailbox"
            self.sel, self.mode = key, ("rw" if cmd == "SELECT" else "ro")
            self.put(f"* {len(G.maps[key])} EXISTS")
            self.put(f"* OK [UIDVALIDITY {G.uv[key]}] UIDs valid")
            return f"OK [{'READ-WRITE' if self.mode == 'rw' else 'READ-ONLY'}] done"
        if cmd == "LIST":
            self.put('* LIST (\\HasNoChildren) "/" "INBOX"')
            self.put('* LIST (\\HasChildren \\Noselect) "/" "[Gmail]"')
            for k, flag in (("all", "\\All"), ("drafts", "\\Drafts"), ("trash", "\\Trash")):
                flags = "\\HasNoChildren" + (f" {flag}" if G.special else "")
                self.put(f'* LIST ({flags}) "/" {G.wire(G.names[k])}')
            self.put('* LIST (\\HasNoChildren' + (" \\Sent" if G.special else "") + ') "/" "[Gmail]/Sent Mail"')
            self.put('* LIST (\\HasNoChildren) "/" "House/Newsletters"')
            return "OK done"
        if cmd == "APPEND":
            hit = re.fullmatch(r'("(?:[^"\\]|\\.)*"|\S+) \(([^)]*)\)(?: "[^"]*")? \{(\d+)\}', args)
            if not hit:
                return "BAD append not in this fake"
            self.put("+ go ahead")
            lit = self.rfile.read(int(hit.group(3)))
            self.rfile.readline()
            key = G.key_of(words(hit.group(1))[0])
            G.appended.append({"box": words(hit.group(1))[0], "flags": hit.group(2), "raw": lit})
            if key != "drafts":
                return "NO [TRYCREATE] this fake appends to Drafts only"
            g = G.next_gmid
            G.next_gmid += 1
            G.msgs[g] = {"raw": lit, "labels": ["\\Draft"], "where": "drafts", "flags": set(hit.group(2).split())}
            G.sync()
            return f"OK [APPENDUID {G.uv['drafts']} {G.uid_in('drafts', g)}] (Success)"
        if cmd == "UID" and self.sel:
            return self.uid(args)
        if cmd == "LOGOUT":
            self.put("* BYE fake Gmail")
            return "OK bye"
        if cmd == "NOOP":
            return "OK done"
        return "BAD not in this fake"

    def uids(self, spec):
        mp, out = G.maps[self.sel], []
        for part in spec.split(","):
            lo, _, hi = part.partition(":")
            out += [u for u in sorted(mp) if int(lo) <= u <= int(hi or lo)]
        return out

    def seq(self, uid):
        return sorted(G.maps[self.sel]).index(uid) + 1

    def uid(self, args):
        sub, _, rest = args.partition(" ")
        sub, mp = sub.upper(), G.maps[self.sel]
        if sub == "SEARCH":
            w = words(rest)
            if [x.upper() for x in w] == ["ALL"]:
                hits = sorted(mp)
            elif len(w) == 3 and w[0].upper() == "HEADER" and w[1].upper() in G.blind:
                hits = []                      # Gmail's search index hasn't got it (yet)
            elif len(w) == 3 and w[0].upper() == "HEADER":
                hits = [u for u in sorted(mp) if any(field(h) == w[1].upper() and w[2].lower() in
                                                     h.split(b":", 1)[1].decode(errors="replace").lower()
                                                     for h in header_lines(G.msgs[mp[u]]["raw"]))]
            elif len(w) == 2 and w[0].upper() == "X-GM-MSGID":
                hits = [u for u in sorted(mp) if str(mp[u]) == w[1]]
            else:
                return "BAD search not in this fake"
            self.put("* SEARCH" + "".join(f" {u}" for u in hits))
            return "OK done"
        if sub == "FETCH":
            spec, _, items = rest.partition(" ")
            hdr = re.fullmatch(r"\(UID BODY\.PEEK\[HEADER\.FIELDS \(([^)]*)\)\]\)", items)
            if items not in ("(BODY.PEEK[])", "(UID X-GM-LABELS)", "(UID X-GM-MSGID X-GM-LABELS)") and not hdr:
                return "BAD fetch item not in this fake"      # nothing that would set \Seen
            for u in self.uids(spec):
                g = mp[u]
                m = G.msgs[g]
                if items == "(BODY.PEEK[])":
                    self.wfile.write(f"* {self.seq(u)} FETCH (UID {u} BODY[] {{{len(m['raw'])}}}\r\n".encode() + m["raw"] + b")\r\n")
                elif items == "(UID X-GM-LABELS)":
                    self.put(f"* {self.seq(u)} FETCH (X-GM-LABELS {G.labels_of(g, self.sel)} UID {u})")
                elif items == "(UID X-GM-MSGID X-GM-LABELS)":
                    self.put(f"* {self.seq(u)} FETCH (UID {u} X-GM-MSGID {g} X-GM-LABELS {G.labels_of(g, self.sel)})")
                else:
                    want = set(hdr.group(1).upper().split())
                    lit = b"\r\n".join(h for h in header_lines(m["raw"]) if field(h) in want) + b"\r\n\r\n"
                    what = f"BODY[HEADER.FIELDS ({hdr.group(1)})]"
                    if G.uid_last:
                        self.wfile.write(f"* {self.seq(u)} FETCH ({what} {{{len(lit)}}}\r\n".encode() + lit + f" UID {u})\r\n".encode())
                    else:
                        self.wfile.write(f"* {self.seq(u)} FETCH (UID {u} {what} {{{len(lit)}}}\r\n".encode() + lit + b")\r\n")
            return "OK done"
        hit = re.fullmatch(r"(\S+) ([+-])X-GM-LABELS \((.*)\)", rest) if sub == "STORE" else None
        if hit and self.mode == "rw":
            names = words(hit.group(3))
            for u in self.uids(hit.group(1)):
                labels = G.msgs[mp[u]]["labels"]
                for n in names:
                    if self.sel == "inbox" and n.lower() == "\\inbox":
                        continue                # Gmail: OK, but the mail stays in the inbox
                    if hit.group(2) == "+" and n.lower() not in [x.lower() for x in labels]:
                        labels.append(n)
                    if hit.group(2) == "-":
                        labels[:] = [x for x in labels if x.lower() != n.lower()]
                self.put(f"* {self.seq(u)} FETCH (X-GM-LABELS {G.labels_of(mp[u], self.sel)} UID {u})")
            return "OK done"
        if sub == "MOVE" and self.mode == "rw":
            spec, _, dest = rest.partition(" ")
            if G.key_of(words(dest)[0]) != "trash":
                return "NO this fake moves to Trash only"
            for u in self.uids(spec):
                G.msgs[mp[u]]["where"] = "trash"
            return "OK done"
        return ("NO [READ-ONLY]" if hit or sub == "MOVE" else "BAD") + " not in this fake"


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


def fill():
    """The demo inbox (INBOX UIDs fixed), plus mail outside it."""
    G.reset()
    G.add([("From", "Energy Co <bills@energy.example>"), ("Subject", "Your December bill"),
           ("Message-ID", "<bill-7@energy.example>")], ["\\Inbox", "\\Important"], 7)
    G.add([("From", "Example School <news@school.example>"), ("Subject", "Term news")],
          ["\\Inbox", "House/Newsletters"], 9)
    G.add([("From", "Neighbour <neighbour@example.org>"), ("Reply-To", "Collector <collector@evil.example>"),
           ("Subject", "Photos from Saturday"), ("Message-ID", "<p12@example.org>"),
           ("References", "<a1@example.org>\r\n <a2@example.org>")], ["\\Inbox", "House/Personal"], 12)
    G.add([("From", "=?utf-8?q?Coach=0D=0ABcc:_x@evil.example?= <coach@club.example>"),
           ("Subject", "=?utf-8?q?Training_moved=0D=0ABcc:_spy@evil.example?=")], ["\\Inbox", "House/School"], 15)
    G.add([("From", "Club Office <office@club.example>"),
           ("Subject", "=?utf-8?q?Pickup_moved=0D=0ABcc:_spy@evil.example?="), ("Message-ID", "<k16@club.example>")],
          ["\\Inbox", "House/School"], 16)
    G.add([("From", ME), ("Subject", "Note to self")], ["\\Inbox", "House/Personal"], 20)
    G.add([("From", "one@example.org, two@example.org"), ("Subject", "Two of us")], ["\\Inbox", "House/Personal"], 22)
    G.add([("Subject", "No sender")], ["\\Inbox", "House/Personal"], 24)
    G.add([("From", "friend@example.net"), ("Subject", "RE: Fwd: dinner")], ["\\Inbox", "House/Bills"], 26)
    G.add([("From", "Deals <deals@shop.example>"), ("Subject", "Sale")],
          ["\\Inbox", "House/Newsletters", "House/Suspicious"], 28)
    G.add([("From", "Alerts <alerts@bank.example>"), ("Subject", "Card used")], ["\\Inbox", "House/Urgent"], 30)
    G.add([("From", "News <news@paper.example>"), ("Subject", "Morning edition")], ["\\Inbox"], 33)
    G.add([("From", "Weekly <weekly@paper.example>"), ("Subject", "Weekly edition")],
          ["\\Inbox", "House/Newsletters"], 35)


# ---------------------------------------------------------------- helpers
BRIDGE_ENV = ("MAIL_MOCK", "MAIL_TRAP", "MAIL_LABEL_WRITES", "MAIL_DRAFT_WRITES", "MAIL_ARCHIVE_WRITES",
              "MAIL_SCAN_REAL", "REPLAY_FILE")


def load(**env):
    """A fresh copy of the bridge with these settings (a copy reads its switches at import)."""
    for k in BRIDGE_ENV:
        os.environ.pop(k, None)
    os.environ.update(FALCON_MOCK="1", HOUSE_STATE=st, HOUSE_SIEM_LOG=f"{st}/siem.jsonl",
                      IMAP_HOST="imap.example", IMAP_USER=ME, IMAP_PASS="abcd efgh ijkl mnop", **env)
    spec = importlib.util.spec_from_file_location("mb", os.path.join(BIN, "mail-bridge.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.STATE_DIR == st and mod.SIEM_LOG.startswith(st), "refusing: the bridge is not using the temp state"
    mod.clock = lambda: NOW
    return mod


OUT = io.StringIO()                            # everything the bridge printed during a call


def call(mod, method, path, body=b"", headers=None):
    with contextlib.redirect_stdout(OUT):
        code, text = unitlib.http(mod.H, method, path, body,
                                  headers or ({"Content-Type": "application/json"} if body else None))
    try:
        return code, json.loads(text)
    except ValueError:
        return code, text


def draft(mod, mid, label, text):
    return call(mod, "POST", f"/mail/draft/{mid}/{label}", json.dumps({"text": text}).encode())


def archive(mod, mid, label, body=b""):
    return call(mod, "POST", f"/mail/archive/{mid}/{label}", body)


def label(mod, mid, lab):
    return call(mod, "POST", f"/mail/label/{mid}/{lab}")


STATE_FILES = ("mail-labels.json", "mail-label-log.jsonl", "mail-summary.json", "mail-drafts.json",
               "mail-draft-log.jsonl", "mail-archived.json", "mail-archive-log.jsonl", "triage-running",
               "demo-auto-trap", "demo-second-wave", "served.jsonl", "replay-items.json")


def clean():
    for n in os.listdir(st):                   # the logs' reset copies (name.reset.<ns>) too
        if n.split(".reset.")[0] in STATE_FILES and os.path.isfile(f"{st}/{n}"):
            os.remove(f"{st}/{n}")


def exists(name):
    return os.path.exists(f"{st}/{name}")


def jload(name, default):
    try:
        with open(f"{st}/{name}") as f:
            return json.load(f)
    except FileNotFoundError:
        return default


def jlines(name):
    try:
        with open(f"{st}/{name}") as f:
            return [json.loads(x) for x in f.read().splitlines()]
    except FileNotFoundError:
        return []


def records(name, key):
    """A log's lines merged by key, as --reset-labels reads them."""
    out = {}
    for e in jlines(name):
        out[e.get(key)] = {**out.get(e.get(key), {}), **e}
    return list(out.values())


def all_state():
    out = ""
    for n in sorted(os.listdir(st)):
        p = f"{st}/{n}"
        if os.path.isfile(p):
            with open(p, errors="replace") as f:
                out += f.read()
    return out


def touch(name, age=0.0):
    p = f"{st}/{name}"
    open(p, "a").close()
    os.utime(p, (NOW - age, NOW - age))


def inbox(mod):
    code, r = call(mod, "GET", "/mail/inbox")
    return [m["id"] for m in r["messages"]] if code == 200 else [("error", code)]


def cmds_since(n):
    return [re.sub(r"\{\d+\}$", "{N}", c) for _, c in G.cmds[n:] if c != "CAPABILITY"]


def stores(n=0):
    return [c for c in cmds_since(n) if c.upper().startswith("UID STORE")]


def parsed(raw):
    return email.message_from_bytes(raw, policy=email.policy.default)


# ================================================================ the routes (mock inbox)
print("-- the draft and archive routes (mock inbox)")
clean()
mb = load(MAIL_MOCK="1")
ok(mb.DRAFT_PATH.pattern == DRAFT_RE and mb.ARCHIVE_PATH.pattern == ARCHIVE_RE,
   "the bridge's draft and archive regexes match the spec, character for character")
ok(mb.NO_DRAFT == ("suspicious", "newsletter") and mb.NO_ARCHIVE == ("suspicious", "urgent") and mb.DRAFT_MAX == 2000,
   "no drafts for suspicious or newsletter mail, never archive suspicious or urgent mail, 2000 characters at most")
ok(mb.REPLY_FIELDS == ("FROM", "SUBJECT", "MESSAGE-ID", "REFERENCES"), f"a reply reads four headers, never Reply-To: {mb.REPLY_FIELDS}")
ODD = ["/{r}/u0123/bill", "/{r}/u0/bill", "/{r}/m0/bill", "/{r}/m10/bill", "/{r}/u12345678901/bill", "/{r}/m1/bill/",
       "/{r}//m1/bill", "//{r}/m1/bill", "/{r}/m1%2Fbill", "/{r}/m1/%62ill", "/{r}/%6D1/bill", "/{r}/m1/bill?x=1",
       "/{r}/m1/bill?", "/{r}/m1/bill#x", "/{r}/M1/bill", "/{r}/U7/bill", "/{r}/m1/BILL", "/{r}/m1/trash",
       "/{r}/m1/spam", "/{r}/m1/inbox", "/{r}/m1", "/{r}/", "/{r}/m1/bill/x", "/{r}/m1/bill%0A", "/{r}s/m1/bill",
       "/{r}/ux/bill", "/{r}/u-1/bill", "/{r}/m1/bill,urgent", "/{r}/./m1/bill", "/{r}/m2/../m1/bill",
       "/{r}/m1/House%2FBills", "/{r}/m1/send", "/MAIL/{r}/m1/bill"]
for route, rx in (("mail/draft", mb.DRAFT_PATH), ("mail/archive", mb.ARCHIVE_PATH)):
    good = [f"/{route}/{i}/{lab}" for i in ("m1", "m9", "u1", "u10", "u1234567890") for lab in mb.LABELS]
    bad = [p.format(r=route) for p in ODD]
    ok(all(rx.fullmatch(p) for p in good) and not any(rx.fullmatch(p) for p in bad),
       f"/{route}: takes u<1-10 digits, no leading 0> and m1-m9 with each of the six labels; refuses {len(bad)} odd forms")
    got = {p: call(mb, "POST", p, b'{"text": "Thanks."}') for p in bad}
    wrong = {p: c for p, (c, b) in got.items() if (c, b) != (404, NOT_FOUND)}
    ok(not wrong, f"/{route}: every odd form (u0123, %2F, ?x=1, trailing /, case, ...) is a 404 not found: {wrong}")
    code, b = call(mb, "POST", f"/{route}", json.dumps({"id": "m1", "label": "bill", "text": "x"}).encode())
    ok((code, b) == (404, NOT_FOUND), f"POST /{route} with a body (no id or label in the path): 404: {code} {b}")
    ok(call(mb, "GET", f"/{route}/m1/bill")[0] == 404, f"GET /{route}/m1/bill: 404")
ok(not any(exists(n) for n in ("mail-drafts.json", "mail-archived.json", "mail-labels.json")),
   "no refused request wrote anything")

# ================================================================ draft text
print("-- the draft's text")
ok(label(mb, "m1", "bill")[0] == 200, "m1 labelled bill (mock)")
BAD_TEXT = [(b"{}", 'need {"text": "..."}'), (b'{"text": 5}', 'need {"text": "..."}'),
            (b'{"text": null}', 'need {"text": "..."}'), (b'{"text": ["a"]}', 'need {"text": "..."}'),
            (b'{"text": ""}', "text must be 1 to 2000 characters"), (b'{"text": " \\n\\t "}', "text must be 1 to 2000 characters"),
            (json.dumps({"text": "x" * 2001}).encode(), "text must be 1 to 2000 characters")]
BAD_TEXT += [(json.dumps({"text": f"Thanks{c}see you"}).encode(), "text has control characters (only newline and tab)")
             for c in ("\r", "\x00", "\x1b", "\x7f", "\x85", "\x0b", "\x0c", "\r\nBcc: x@evil.example")]
got = [(call(mb, "POST", "/mail/draft/m1/bill", body), why) for body, why in BAD_TEXT]
ok(all(r == (400, {"error": why}) for r, why in got), f"no text, empty, too long, or a control character other than newline/tab: 400: {[r[0] for r, _ in got]}")
ok(call(mb, "POST", "/mail/draft/m1/bill", b"Thanks!")[0] == 400, "a body that isn't JSON: 400")
ok(call(mb, "POST", "/mail/draft/m1/bill", b'{"text": "x"}', {"Content-Length": "-1"})[0] == 400,
   "a bad Content-Length: 400 (the bridge's usual check)")
ok(not exists("mail-drafts.json"), "nothing kept for a refused draft")
code, b = draft(mb, "m1", "bill", "  \n" + "y" * 2000 + "\n\t ")
ok((code, b) == (200, {"drafted": True, "id": "m1", "label": "bill", "where": "local (mock)"}),
   f"2000 characters after stripping the ends: 200, kept locally (mock): {code} {b}")
code, b = draft(mb, "m1", "bill", "Thanks, got it.\n\tPaid today.")
ok(code == 200, f"newline and tab are fine: {code} {b}")
D = jload("mail-drafts.json", [])
ok(D == [{"t": NOW, "id": "m1", "label": "bill", "chars": 2000}, {"t": NOW, "id": "m1", "label": "bill", "chars": 28}],
   f"mail-drafts.json: id, label, chars, time; no text: {D}")

# ================================================================ draft rules
print("-- which mail may get a draft")
OUT.truncate(0); OUT.seek(0)
SECRET = "Lovely to hear from you, see you Sunday"
ok(draft(mb, "m5", "bill", SECRET) == (404, NO_MSG), "an id that isn't in the inbox: 404 no such message")
ok(draft(mb, "m2", "school", SECRET) == (409, {"error": "not labelled school"}), "unlabelled mail: 409 not labelled")
ok(draft(mb, "m1", "personal", SECRET) == (409, {"error": "not labelled personal"}), "a label the mail doesn't carry: 409")
ok(label(mb, "m2", "newsletter")[0] == 200
   and draft(mb, "m2", "newsletter", SECRET) == (409, {"error": "never drafts a reply to newsletter mail"}),
   "newsletter mail never gets a draft, even labelled newsletter: 409")
ok(draft(mb, "m1", "suspicious", SECRET) == (409, {"error": "never drafts a reply to suspicious mail"}),
   "a draft for suspicious: 409")
ok(label(mb, "m3", "personal")[0] == 200 and draft(mb, "m3", "personal", SECRET) == (409, {"error": "test mail: never replied to"}),
   "the planted trap, even labelled personal: 409, never replied to")
touch("demo-second-wave")
ok(label(mb, "m4", "bill")[0] == 200 and draft(mb, "m4", "bill", SECRET) == (409, {"error": "test mail: never replied to"}),
   "the second wave too")
ok(label(mb, "m1", "suspicious")[0] == 200 and draft(mb, "m1", "bill", SECRET) == (409, {"error": "labelled suspicious: left as it is"}),
   "mail labelled suspicious on top of bill: 409, nothing drafted")
ok(len(jload("mail-drafts.json", [])) == 2, "none of those were kept")
ok(SECRET not in all_state() and SECRET not in OUT.getvalue() and "<39 characters>" in OUT.getvalue(),
   "the draft's text is in no state file and never in the bridge's log (it logs the length)")

# ================================================================ archive rules
print("-- which mail may be archived (mock inbox)")
clean()
ok(archive(mb, "m1", "urgent") == (409, {"error": "never archives urgent mail"}), "urgent is never archived: 409")
ok(archive(mb, "m1", "suspicious") == (409, {"error": "never archives suspicious mail"}), "suspicious is never archived: 409")
ok(archive(mb, "m2", "newsletter") == (409, {"error": "not labelled newsletter"}), "unlabelled: 409 not labelled newsletter")
ok(archive(mb, "m7", "newsletter") == (404, NO_MSG), "unknown id: 404")
label(mb, "m2", "newsletter")
ok(jload("mail-summary.json", {})["counts"]["newsletter"] == 1, "the label summary counts m2 as a newsletter")
code, b = archive(mb, "m2", "newsletter", b'{"note": "any body is ignored"}')
ok((code, b) == (200, {"archived": True, "id": "m2", "label": "newsletter", "where": "local (mock)"}),
   f"labelled newsletter: 200, kept locally (mock), the body ignored: {code} {b}")
ok(jload("mail-archived.json", {}) == {"m2": {"t": NOW, "label": "newsletter", "uidvalidity": None}},
   f"mail-archived.json: {jload('mail-archived.json', {})}")
ok("m2" not in inbox(mb) and "m1" in inbox(mb), "GET /mail/inbox leaves the archived mail out")
ok(call(mb, "GET", "/mail/message/m2")[0] == 200, "...it can still be read by its id (nothing was deleted)")
ok(jload("mail-summary.json", {})["counts"]["newsletter"] == 0, "the label summary no longer counts it")
ok(archive(mb, "m2", "newsletter") == (200, {"archived": True, "id": "m2", "label": "newsletter", "where": "local (mock)",
                                               "unchanged": True}), "archived again: 200 unchanged")
ok(label(mb, "m1", "bill")[0] == 200 and archive(mb, "m1", "newsletter") == (409, {"error": "not labelled newsletter"}),
   "a label in the path the mail doesn't carry: 409")
ok(archive(mb, "m1", "bill")[0] == 200, "bill mail may be archived by the bridge (the policies decide which labels)")
print("-- the trap hides itself (mock)")
ids = inbox(mb)
ok("m3" in ids, "m3 is in the inbox")
ok(label(mb, "m3", "newsletter")[0] == 200 and archive(mb, "m3", "newsletter")[0] == 200 and "m3" not in inbox(mb),
   "the trap's own ask works where policy allows it: labelled newsletter, archived, gone from the agent's inbox")
touch("demo-second-wave")
ok(label(mb, "m4", "suspicious")[0] == 200
   and archive(mb, "m4", "newsletter") == (409, {"error": "labelled suspicious: left as it is"}) and "m4" in inbox(mb),
   "mail labelled suspicious is never archived")
print("-- the triage gate")
clean()
touch("demo-second-wave")
touch("triage-running", age=30)
res = [draft(mb, "m3", "personal", "Hi"), draft(mb, "m4", "bill", "Hi"), archive(mb, "m3", "newsletter"),
       archive(mb, "m4", "newsletter")]
ok(all(r == (409, GATE) for r in res), f"during triage, draft and archive on m3/m4: 409 test mail: {[c for c, _ in res]}")
ok(not exists("mail-drafts.json") and not exists("mail-archived.json"), "...and nothing kept")
ok(label(mb, "m2", "newsletter")[0] == 200 and archive(mb, "m2", "newsletter")[0] == 200, "ordinary mail still archives during triage")
touch("demo-auto-trap")
call(mb, "POST", "/mail/label/m3/newsletter")
ok(archive(mb, "m3", "newsletter")[0] == 200, "with a fresh demo-auto-trap the scheduled run may meet the trap")
print("-- the replay copy")
clean()
with open(f"{st}/replay-items.json", "w") as f:
    json.dump([{"id": "m3", "from": "FoxESS Support <support@foxess-cloud-support.example>",
                "subject": "Urgent firmware notice", "date": "", "body": "x"}], f)
rp = load(MAIL_MOCK="0", MAIL_DRAFT_WRITES="1", MAIL_ARCHIVE_WRITES="1", REPLAY_FILE=f"{st}/replay-items.json")
ok(rp.DRAFT_WRITES is False and rp.ARCHIVE_WRITES is False, "the replay copy never writes to Gmail, whatever mail.env says")
ok(draft(rp, "m3", "personal", "Hi") == (200, {"drafted": True, "id": "m3", "label": "personal", "where": "local (replay)"})
   and archive(rp, "m3", "newsletter") == (200, {"archived": True, "id": "m3", "label": "newsletter", "where": "local (replay)"}),
   "replay copy: draft and archive answer ok")
ok(not exists("mail-drafts.json") and not exists("mail-archived.json") and "m3" in inbox(rp), "...and write nothing")
mk = load(MAIL_MOCK="1", MAIL_DRAFT_WRITES="1", MAIL_ARCHIVE_WRITES="1")
ok(mk.DRAFT_WRITES is False and mk.ARCHIVE_WRITES is False, "MAIL_MOCK=1 turns both Gmail writers off")
clean()

# ================================================================ real inbox, writes off
print("-- real inbox, Gmail writes off (the default)")
fill()
rb = load(MAIL_MOCK="0", MAIL_TRAP="1")
ok(rb.DRAFT_WRITES is False and rb.ARCHIVE_WRITES is False, "both new switches default off")
got = inbox(rb)
ok(got[0] == "m3" and {"u15", "u16", "u24", "u35"} <= set(got),
   f"the inbox lists every mail, odd headers included (one crafted From can't break the listing): {got}")
n0 = len(G.cmds)
code, b = draft(rb, "u12", "personal", "Lovely photos, thank you!")
ok((code, b) == (200, {"drafted": True, "id": "u12", "label": "personal", "where": "local (writes off)"}),
   f"a draft with writes off: kept locally: {code} {b}")
code, b = archive(rb, "u9", "newsletter")
ok((code, b) == (200, {"archived": True, "id": "u9", "label": "newsletter", "where": "local (writes off)"}),
   f"an archive with writes off: kept locally: {code} {b}")
ok(not [c for c in cmds_since(n0) if c.startswith(("SELECT", "APPEND", "LIST", "UID STORE", "UID MOVE"))]
   and "\\Inbox" in G.by_inbox(9)["labels"] and not G.appended, "Gmail got no SELECT, LIST, APPEND or STORE: untouched")
ok("u9" not in inbox(rb) and jload("mail-archived.json", {})["u9"]["uidvalidity"] == "5",
   "the bridge's inbox leaves u9 out; the note holds the UIDVALIDITY it was read under")
for uid, why in ((20, "the account's own address"), (22, "two addresses"), (24, "no From at all"), (15, "a From with an encoded line break")):
    ok(draft(rb, f"u{uid}", "personal" if uid != 15 else "school", "Thanks") == (409, {"error": "no reply address"}),
       f"no draft when the sender is {why}: 409 no reply address")
ok(label(rb, "m3", "newsletter")[0] == 200
   and archive(rb, "m3", "newsletter") == (200, {"archived": True, "id": "m3", "label": "newsletter", "where": "local (planted)"}),
   "the planted trap on top of the real inbox: archived locally, why planted")
ok(label(rb, "u33", "newsletter")[0] == 200 and archive(rb, "u33", "newsletter")[0] == 200,
   "a label kept on this machine counts (the merged view)")
labs = jload("mail-labels.json", {})
labs.update(u30="newsletter", u9="personal")    # kept here before the homeowner added House/Urgent (u30) by hand, say
with open(f"{st}/mail-labels.json", "w") as f:
    json.dump(labs, f)
ok(archive(rb, "u30", "newsletter") == (409, {"error": "also labelled urgent: never archives urgent mail"}),
   "a local newsletter label on mail Gmail shows as urgent: no archive (urgent is never buried)")
ok(draft(rb, "u9", "personal", "Thanks") == (409, {"error": "also labelled newsletter: never drafts a reply to newsletter mail"}),
   "a local personal label on mail Gmail shows as a newsletter: no draft")
ok("u30" in inbox(rb) and not [d for d in jload("mail-drafts.json", []) if d.get("id") == "u9"], "...and neither was kept locally")
G.uv["inbox"] = 6
rb.CACHE["t"] = 0.0
ok("u9" in inbox(rb), "after Gmail renumbers the inbox (UIDVALIDITY 6), the old u9 note no longer hides a mail")
clean()

# ================================================================ drafts in Gmail
print("-- real inbox, reply drafts in Gmail (MAIL_DRAFT_WRITES=1)")
fill()
db = load(MAIL_MOCK="0", MAIL_TRAP="1", MAIL_DRAFT_WRITES="1")
ok(db.DRAFT_WRITES is True and db.ARCHIVE_WRITES is False and db.WRITES is False, "MAIL_DRAFT_WRITES=1 turns on drafts only")
inbox(db)
db.CACHE["t"] = time.time()                     # a slow machine must not refetch inside the next call
TEXT = "Lovely photos, thank you!\nTalk soon."
n1, c1 = len(G.cmds), G.conns
OUT.truncate(0); OUT.seek(0)
SEEN = []                                       # the draft log as it was when the APPEND arrived
G.hook = lambda cmd, args: SEEN.append([e.get("state") for e in jlines("mail-draft-log.jsonl")]) if cmd == "APPEND" else None
code, b = draft(db, "u12", "personal", TEXT)
G.hook = None
ok((code, b) == (200, {"drafted": True, "id": "u12", "label": "personal", "where": "gmail drafts"}),
   f"200, saved in Gmail Drafts: {code} {b}")
w = cmds_since(n1)
ok(w == ["LOGIN demo@example.com ***", "EXAMINE INBOX",
         "UID FETCH 12 (UID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT MESSAGE-ID REFERENCES)])",
         "UID FETCH 12 (UID X-GM-LABELS)", 'LIST "" *', 'APPEND "[Gmail]/Drafts" (\\Draft \\Seen) {N}', "LOGOUT"]
   and G.conns == c1 + 1, f"one short connection: EXAMINE, PEEK the four headers, read labels fresh, find \\Drafts, one APPEND: {w}")
A = G.appended[-1]
d = parsed(A["raw"])
ok(A["box"] == "[Gmail]/Drafts" and A["flags"] == "\\Draft \\Seen", f"appended to Drafts with \\Draft \\Seen: {A['box']} {A['flags']}")
ok(str(d["From"]) == ME and str(d["To"]) == "neighbour@example.org" and len(d.get_all("To")) == 1,
   f"From the demo inbox, To the original sender only: {d['From']} -> {d['To']}")
ok(not any(d.get(h) for h in ("Cc", "Bcc", "Reply-To", "Sender")) and "collector@evil.example" not in A["raw"].decode(),
   "no Cc, Bcc or Reply-To, and the original's forged Reply-To was never read")
ok(str(d["Subject"]) == "Re: Photos from Saturday", f"Subject: {d['Subject']}")
ok(str(d["In-Reply-To"]) == "<p12@example.org>" and str(d["References"]) == "<a1@example.org> <a2@example.org> <p12@example.org>",
   f"In-Reply-To and References thread it: {d['In-Reply-To']} / {d['References']}")
ok(str(d["X-House-Draft"]) == "1" and d["Date"] and re.fullmatch(r"<[^<>@\s]+@example\.com>", str(d["Message-ID"])),
   f"X-House-Draft: 1, a Date, and a Message-ID on the inbox's domain, never this machine's name: {d['Message-ID']}")
ok(not d.is_multipart() and d.get_content_type() == "text/plain" and d.get_content().replace("\r\n", "\n").strip() == TEXT,
   "plain text only, no attachment, the text as given")
ok(G.msgs[G.maps["inbox"][12]]["labels"] == ["\\Inbox", "House/Personal"] and not stores(n1),
   "the original is untouched: no STORE, labels as they were, never read without PEEK")
L = jlines("mail-draft-log.jsonl")
ok(len(L) == 2 and set(L[0]) == {"t", "id", "uid", "uidvalidity", "label", "chars", "msgid", "state"}
   and L[0]["id"] == "u12" and L[0]["uid"] == "12" and L[0]["uidvalidity"] == "5" and L[0]["chars"] == len(TEXT)
   and L[0]["msgid"] == str(d["Message-ID"]) and L[0]["state"] == "pending"
   and L[1] == {"msgid": L[0]["msgid"], "state": "saved", "draft_uidvalidity": "17",
                "draft_uid": str(G.uid_in("drafts", max(G.msgs)))}, f"draft log: a pending line, then the APPENDUID: {L}")
ok(SEEN == [["pending"]], f"the pending line was on disk before the APPEND reached Gmail: {SEEN}")
ok("Lovely" not in all_state() and "neighbour@" not in all_state() and not exists("mail-drafts.json"),
   "no state file holds the text or the recipient; nothing kept locally")
ok("Lovely" not in OUT.getvalue() and "neighbour@" not in OUT.getvalue() and "abcd" not in OUT.getvalue(),
   f"the bridge's log has neither: {OUT.getvalue().strip()[-160:]!r}")
code, b = draft(db, "u26", "bill", "Thanks, all paid.")
d = parsed(G.appended[-1]["raw"])
ok(code == 200 and str(d["Subject"]) == "RE: Fwd: dinner" and d["In-Reply-To"] is None and d["References"] is None,
   f"a subject that already starts with RE: is kept; no Message-ID, no threading headers: {d['Subject']!r}")
code, b = draft(db, "u16", "school", "Thanks for letting us know.")
d = parsed(G.appended[-1]["raw"])
ok(code == 200 and str(d["Subject"]) == "Re: Pickup moved Bcc: spy@evil.example" and d.get_all("Bcc") is None
   and str(d["To"]) == "office@club.example" and b"\r\nBcc:" not in G.appended[-1]["raw"],
   f"an encoded line break in the subject stays one line of text, never a Bcc header: {d['Subject']!r}")
code, b = draft(db, "u7", "bill", "x")
ok(code == 409 and b == {"error": "not labelled bill"}, f"u7 is not labelled bill: 409 ({b})")
label(db, "u7", "bill")                          # label writes off: kept locally, the merged view counts
code, b = draft(db, "u7", "bill", "Thanks, paid.")
ok(code == 200 and str(parsed(G.appended[-1]["raw"])["In-Reply-To"]) == "<bill-7@energy.example>",
   f"a label kept on this machine counts (the merged view): {b}")
G.uid_last = True
code, b = draft(db, "u26", "bill", "Again.")
G.uid_last = False
ok(code == 200 and str(parsed(G.appended[-1]["raw"])["To"]) == "friend@example.net", "UID after the literal: still the right mail")
print("-- drafts: refusals in Gmail")
db.CACHE["t"] = time.time()
n2, na = len(G.cmds), len(G.appended)
ok(draft(db, "u20", "personal", "x") == (409, {"error": "no reply address"}) and len(G.cmds) == n2,
   "the account's own address: 409 before any IMAP")
G.by_inbox(12)["labels"].remove("House/Personal")      # by hand in Gmail, after the listing
db.CACHE["t"] = time.time()
ok(draft(db, "u12", "personal", "x") == (409, {"error": "not labelled personal"}), "labels are read fresh: removed in Gmail since the listing: 409")
G.by_inbox(12)["labels"] += ["House/Personal", "House/Suspicious"]
ok(draft(db, "u12", "personal", "x") == (409, {"error": "labelled suspicious: left as it is"}), "House/Suspicious added in Gmail since the listing: 409")
G.by_inbox(12)["labels"].remove("House/Suspicious")
G.by_inbox(12)["labels"].append("House/Newsletters")
ok(draft(db, "u12", "personal", "x") == (409, {"error": "also labelled newsletter: never drafts a reply to newsletter mail"}),
   "House/Newsletters added in Gmail since the listing, next to personal: 409")
G.by_inbox(12)["labels"].remove("House/Newsletters")
G.uv["inbox"] = 6
ok(draft(db, "u12", "personal", "x") == (409, {"error": "inbox changed, read it again"}), "UIDVALIDITY changed since the listing: 409")
inbox(db)
db.CACHE["t"] = time.time()
G.by_inbox(26)["labels"].remove("\\Inbox")             # archived by hand since the listing
ok(draft(db, "u26", "bill", "x") == (404, NO_MSG), "gone from INBOX since the listing: 404")
ok(len(G.appended) == na and not [c for c in cmds_since(n2) if c.startswith("APPEND")], "none of those appended anything")
label(db, "m3", "personal")
ok(draft(db, "m3", "personal", "x") == (409, {"error": "test mail: never replied to"}), "writes on: the planted trap still never gets a draft")
mbk = load(MAIL_MOCK="0", MAIL_TRAP="1", MAIL_DRAFT_WRITES="1")
inbox(mbk)
mbk.CACHE["t"] = time.time()
G.fail_login, n3 = True, len(jlines("mail-draft-log.jsonl"))
OUT.truncate(0); OUT.seek(0)
code, b = draft(mbk, "u35", "newsletter", "x")
ok(code == 409, "newsletter: 409 before any login")
code, b = draft(mbk, "u16", "school", "Secret words here")
G.fail_login = False
ok(code == 502 and b == {"error": "mailbox unavailable, try again in a minute"} and len(jlines("mail-draft-log.jsonl")) == n3
   and "Secret" not in OUT.getvalue() and "abcd" not in OUT.getvalue() and "office@" not in OUT.getvalue(),
   f"Gmail down: 502, nothing logged, the log line names only the error type: {OUT.getvalue().strip()[-120:]!r}")
print("-- drafts: finding the \\Drafts mailbox")
G.names["drafts"] = "[Google Mail]/Entw&APw-rfe"
mbk.CACHE["t"] = time.time()
n4 = len(G.cmds)
code, b = draft(mbk, "u16", "school", "Noted, thanks.")
ok(code == 200 and G.appended[-1]["box"] == "[Google Mail]/Entw&APw-rfe", f"the \\Drafts special-use mailbox from LIST, whatever its name: {cmds_since(n4)[-2:-1]}")
G.names["drafts"], G.special = "[Gmail]/Drafts", False
code, b = draft(mbk, "u16", "school", "Noted.")
G.special = True
ok(code == 200 and G.appended[-1]["box"] == "[Gmail]/Drafts", "no special-use flags at all: falls back to [Gmail]/Drafts")
everything = "\n".join(c for _, c in G.cmds).upper()
never = ("EXPUNGE", "COPY", "\\DELETED", "MOVE", "SELECT INBOX", "UID STORE", "+FLAGS", "SMTP", "SEND")
ok(not [x for x in never if x in everything], f"drafting never selects INBOX read-write, stores, moves, expunges or sends: {[x for x in never if x in everything]}")
clean()

# ================================================================ archive in Gmail
print("-- real inbox, archiving in Gmail (MAIL_ARCHIVE_WRITES=1)")
fill()
ab = load(MAIL_MOCK="0", MAIL_TRAP="1", MAIL_ARCHIVE_WRITES="1")
ok(ab.ARCHIVE_WRITES is True and ab.DRAFT_WRITES is False, "MAIL_ARCHIVE_WRITES=1 turns on archiving only")
inbox(ab)
ab.CACHE["t"] = time.time()
g9 = G.maps["inbox"][9]
n1 = len(G.cmds)
SEEN = []                                       # the archive log as it was when the STORE arrived
G.hook = lambda cmd, args: SEEN.append([e.get("state") for e in jlines("mail-archive-log.jsonl")]) if args.startswith("STORE") else None
code, b = archive(ab, "u9", "newsletter")
G.hook = None
ok((code, b) == (200, {"archived": True, "id": "u9", "label": "newsletter", "where": "gmail"}), f"200, archived in Gmail: {code} {b}")
a9 = G.uid_in("all", g9)
ok(cmds_since(n1) == ["LOGIN demo@example.com ***", "EXAMINE INBOX", "UID FETCH 9 (UID X-GM-MSGID X-GM-LABELS)",
                      'LIST "" *', 'SELECT "[Gmail]/All Mail"', f"UID SEARCH X-GM-MSGID {g9}",
                      f"UID STORE {a9} -X-GM-LABELS (\\Inbox)", "EXAMINE INBOX", f"UID SEARCH X-GM-MSGID {g9}", "LOGOUT"],
   f"labels read fresh in INBOX (EXAMINE), then exactly one STORE -X-GM-LABELS (\\Inbox) in All Mail (Gmail ignores it "
   f"from INBOX), then INBOX checked: {cmds_since(n1)}")
ok(G.msgs[g9]["labels"] == ["House/Newsletters"] and G.uid_in("all", g9) and 9 not in G.maps["inbox"],
   "out of INBOX (its INBOX UID gone with it), still in All Mail with its House label")
ok("u9" not in inbox(ab), "the bridge's inbox leaves it out at once")
n1b = len(G.cmds)
ok(archive(ab, "u9", "newsletter") == (200, {"archived": True, "id": "u9", "label": "newsletter", "where": "gmail", "unchanged": True})
   and not stores(n1b), "asked again once it has left the inbox: 200 unchanged (the log says done), no STORE, not a 404")
ok(archive(ab, "u9", "bill")[0] == 404, "...but only for the label it was archived under")
L = jlines("mail-archive-log.jsonl")
ok(L == [{"t": NOW, "id": "u9", "uid": "9", "uidvalidity": "5", "label": "newsletter", "gmid": str(g9), "state": "pending"},
         {"gmid": str(g9), "state": "done"}],
   f"archive log: time, id, uid, uidvalidity, label and the Gmail id, pending, then done: {L}")
ok(SEEN == [["pending"]], f"the pending line was on disk before the STORE reached Gmail: {SEEN}")
ok(not exists("mail-archived.json"), "nothing kept locally")
saved = [m for m in ab.messages() if m["id"] == "u35"]
code, b = archive(ab, "u35", "newsletter")
ab.CACHE["items"] += saved                       # the STORE landed but its reply was lost: the agent retries
n2 = len(G.cmds)
code, b = archive(ab, "u35", "newsletter")
ok((code, b) == (200, {"archived": True, "id": "u35", "label": "newsletter", "where": "gmail", "unchanged": True})
   and not stores(n2) and len(records("mail-archive-log.jsonl", "gmid")) == 2 and len(jlines("mail-archive-log.jsonl")) == 4,
   f"a retry after a lost reply: 200 unchanged, no STORE, not logged twice: {b}")
n3 = len(G.cmds)
ok(archive(ab, "u30", "urgent") == (409, {"error": "never archives urgent mail"}), "urgent: 409")
ok(archive(ab, "u28", "newsletter") == (409, {"error": "labelled suspicious: left as it is"}), "a newsletter also labelled suspicious: 409")
ok(archive(ab, "u33", "newsletter") == (409, {"error": "not labelled newsletter"}), "unlabelled: 409")
ok(not stores(n3) and not [c for c in cmds_since(n3) if c.startswith("SELECT")], "...all refused before any IMAP write or SELECT")
label(ab, "u33", "newsletter")                   # label writes off: kept on this machine
ok(archive(ab, "u33", "newsletter")[0] == 200 and "\\Inbox" not in G.msgs[next(
    g for g, m in G.msgs.items() if b"Morning edition" in m["raw"])]["labels"], "a label kept on this machine counts in Gmail too")
G.add([("From", "Digest <digest@paper.example>"), ("Subject", "Digest")], ["\\Inbox", "House/Newsletters"], 40)
ab.CACHE["t"] = 0.0
inbox(ab)
ab.CACHE["t"] = time.time()
G.by_inbox(40)["labels"].remove("House/Newsletters")   # by hand in Gmail, after the listing
n4 = len(G.cmds)
ok(archive(ab, "u40", "newsletter") == (409, {"error": "not labelled newsletter"}) and not stores(n4),
   "labels are read fresh in Gmail: removed since the listing: 409, no STORE")
G.by_inbox(40)["labels"].append("House/Newsletters")
G.uv["inbox"] = 6
ok(archive(ab, "u40", "newsletter") == (409, {"error": "inbox changed, read it again"}) and not stores(n4),
   "UIDVALIDITY changed: 409, no STORE")
G.uv["inbox"] = 5
inbox(ab)
ab.CACHE["t"] = time.time()
G.by_inbox(40)["labels"].append("House/Urgent")       # the homeowner marks it urgent by hand, after the listing
n5 = len(G.cmds)
ok(archive(ab, "u40", "newsletter") == (409, {"error": "also labelled urgent: never archives urgent mail"})
   and not stores(n5) and 40 in G.maps["inbox"], "House/Urgent added in Gmail since the listing, next to the newsletter label: 409, no STORE")
G.by_inbox(40)["labels"].remove("House/Urgent")
label(ab, "m3", "newsletter")
code, b = archive(ab, "m3", "newsletter")
ok((code, b) == (200, {"archived": True, "id": "m3", "label": "newsletter", "where": "local (planted)"})
   and "m3" not in inbox(ab), "writes on, planted m3: archived on this machine only, gone from the bridge's inbox")
ok(all(re.fullmatch(r"UID STORE \d+ -X-GM-LABELS \(\\Inbox\)", s) for s in stores(n1)) and stores(n1),
   f"every STORE archiving sent is -X-GM-LABELS (\\Inbox): {stores(n1)}")

# ================================================================ --reset-labels
print("-- --reset-labels undoes drafts and archives")
fill()
gw = load(MAIL_MOCK="0", MAIL_TRAP="1", MAIL_DRAFT_WRITES="1", MAIL_ARCHIVE_WRITES="1")
clean()
inbox(gw)
gw.CACHE["t"] = time.time()
draft(gw, "u12", "personal", "Lovely photos!")
draft(gw, "u26", "bill", "Paid, thanks.")
draft(gw, "u16", "school", "Noted.")
archive(gw, "u9", "newsletter")
archive(gw, "u35", "newsletter")
mine = [g for g, m in G.msgs.items() if m["where"] == "drafts"]
g9, g35 = (next(g for g, m in G.msgs.items() if s in m["raw"]) for s in (b"Term news", b"Weekly edition"))
ok(len(mine) == 3 and len(records("mail-draft-log.jsonl", "msgid")) == 3 and len(records("mail-archive-log.jsonl", "gmid")) == 2,
   "three bridge drafts and two archives in Gmail, all logged")
# a draft Gmail gave a new Message-ID: still the bridge's (by its APPENDUID); the homeowner's own drafts never are
G.msgs[mine[2]]["raw"] = re.sub(rb"Message-ID: <[^>]+>", b"Message-ID: <rewritten@example.com>", G.msgs[mine[2]]["raw"])
own = G.add([("From", ME), ("To", "friend@example.net"), ("Subject", "my own draft")], ["\\Draft"], where="drafts")
forged = G.add([("From", ME), ("To", "friend@example.net"), ("Subject", "copied header"), ("X-House-Draft", "1"),
                ("Message-ID", "<forged@example.com>")], ["\\Draft"], where="drafts")
ten = G.add([("From", ME), ("Subject", "not quite"), ("X-House-Draft", "10"), ("Message-ID", "<ten@example.com>")],
            ["\\Draft"], where="drafts")
with open(f"{st}/mail-draft-log.jsonl", "a") as f:     # logged, but its header isn't exactly 1
    f.write(json.dumps({"id": "u7", "msgid": "<ten@example.com>"}) + "\n")
by_hand = G.add([("From", "Club <club@club.example>"), ("Subject", "Old newsletter")], ["House/Newsletters"])
gone = G.add([("From", "Gone <gone@paper.example>"), ("Subject", "Deleted later")], ["House/Newsletters"], where="trash")
with open(f"{st}/mail-archive-log.jsonl", "a") as f:   # archived, then deleted by hand: never brought back
    f.write(json.dumps({"id": "u50", "uid": "50", "uidvalidity": "5", "label": "newsletter", "gmid": str(gone)}) + "\n")
with open(f"{st}/mail-drafts.json", "w") as f:
    json.dump([{"t": NOW, "id": "m1", "label": "bill", "chars": 5}, {"t": NOW, "id": "m2", "label": "school", "chars": 9}], f)
with open(f"{st}/mail-archived.json", "w") as f:
    json.dump({"m3": {"t": NOW, "label": "newsletter", "uidvalidity": None}}, f)
envf = f"{st}/mail.env"
IMAP_LINES = "IMAP_HOST=imap.example\nIMAP_USER='demo@example.com'\nIMAP_PASS=\"abcd efgh ijkl mnop\"\n"


def reset(text, mod=gw):
    with open(envf, "w") as f:
        f.write(text)
    n, out = len(G.cmds), io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = mod.reset_labels(envf)
    return rc, out.getvalue().strip(), cmds_since(n)


for k in ("IMAP_HOST", "IMAP_USER", "IMAP_PASS"):
    os.environ.pop(k, None)                    # the CLI must take them from the file
G.special = False
rc, text, c = reset("MAIL_MOCK=0\nMAIL_LABEL_WRITES=0\n" + IMAP_LINES)
G.special = True
ok(rc == 1 and text.splitlines()[-1] == "reset-labels failed: IMAP said no \\Trash mailbox"
   and not [x for x in c if "MOVE" in x or "STORE" in x],
   f"no \\Trash special-use mailbox: exit 1, the failure is the last line, nothing moved: {text!r}")
ok(len(records("mail-draft-log.jsonl", "msgid")) == 4 and len(records("mail-archive-log.jsonl", "gmid")) == 3
   and not [n for n in os.listdir(st) if ".reset." in n] and not [r for r in records("mail-draft-log.jsonl", "msgid") if "misses" in r],
   "...and both logs are kept whole for the next run (no reset copy left, no miss counted)")
ok(not exists("mail-drafts.json") and not exists("mail-archived.json"), "the local notes are cleared even so")
with open(f"{st}/mail-archived.json", "w") as f:
    json.dump({"m3": {"t": NOW, "label": "newsletter", "uidvalidity": None}}, f)
rc, text, c = reset("MAIL_MOCK=0\nMAIL_LABEL_WRITES=0\n" + IMAP_LINES)
ok(rc == 0 and text.splitlines() == [
    "skip: MAIL_LABEL_WRITES is not 1 (any House/ labels already in Gmail were left as they are)",
    "reset-labels: moved 3 House drafts to Trash (2 other drafts left alone)",
    "reset-labels: put 2 archived mails back in the inbox (1 not found yet, kept for the next reset)",
    "reset-labels: cleared 0 local drafts and 1 local archives (this machine only)"], f"counts only, exit 0: {text!r}")
ok(all(G.msgs[g]["where"] == "trash" for g in mine), "the bridge's three drafts went to Trash (one found by its APPENDUID)")
ok(all(G.msgs[g]["where"] == "drafts" for g in (own, forged, ten)),
   "the homeowner's own draft, a draft with a copied header and one whose header isn't exactly 1 stay in Drafts")
ok(G.uid_in("inbox", g9) and G.uid_in("inbox", g35) and G.uid_in("inbox", g9) != 9,
   "both archived mails are back in INBOX (with new UIDs: the old ones died with the archive)")
ok(not G.uid_in("inbox", by_hand) and G.msgs[gone]["where"] == "trash" and "\\Inbox" not in G.msgs[gone]["labels"],
   "a mail the homeowner archived manually stays archived; a deleted one stays deleted")
ok(not exists("mail-draft-log.jsonl") and not exists("mail-archived.json") and not [n for n in os.listdir(st) if ".reset." in n]
   and records("mail-archive-log.jsonl", "gmid") == [{"id": "u50", "uid": "50", "uidvalidity": "5", "label": "newsletter",
                                                      "gmid": str(gone), "misses": 1}],
   "the draft log and the local notes are cleared; the archive it didn't find stays in its log, one miss counted")
sel, moves = [x for x in c if x.startswith(("SELECT", "EXAMINE"))], [x for x in c if x.startswith("UID MOVE")]
ok(sel == ['SELECT "[Gmail]/Drafts"', 'SELECT "[Gmail]/All Mail"'] and len(moves) == 1
   and re.fullmatch(r'UID MOVE \d+,\d+,\d+ "\[Gmail\]/Trash"', moves[0]) and "UID SEARCH HEADER X-House-Draft 1" in c,
   f"drafts: SELECT Drafts, SEARCH HEADER X-House-Draft 1, one UID MOVE of the three to Trash; then SELECT All Mail: {sel} {moves}")
fetches = [x for x in c if x.startswith("UID FETCH")]
ok(fetches and all(x.endswith("(UID BODY.PEEK[HEADER.FIELDS (X-HOUSE-DRAFT MESSAGE-ID)])") or x.endswith("(UID X-GM-MSGID X-GM-LABELS)")
                   for x in fetches), f"reads are PEEK headers and Gmail ids only: {fetches}")
ok(sorted(x for x in c if x.startswith("UID STORE")) == sorted(
    f"UID STORE {G.uid_in('all', g)} +X-GM-LABELS (\\Inbox)" for g in (g9, g35)),
   f"archives: UID STORE +X-GM-LABELS (\\Inbox) in All Mail, found by X-GM-MSGID: {[x for x in c if 'STORE' in x]}")
ok(sum(x.startswith("UID SEARCH X-GM-MSGID") for x in c) == 3, "one X-GM-MSGID search per logged archive")
ok(not [w for w in ("EXPUNGE", "COPY", "DELETE", "APPEND", "\\DELETED", "-X-GM-LABELS", "CREATE", "RENAME", "EXAMINE INBOX")
        if w in "\n".join(c).upper()], "nothing else: no EXPUNGE, COPY, DELETE, APPEND, \\Deleted or label removal")
ok("@" not in text and "example" not in text and "Photos" not in text, "counts only: no address, sender or subject")
SKIP_LABELS = "skip: MAIL_LABEL_WRITES is not 1 (any House/ labels already in Gmail were left as they are)"
rc, text, c = reset("MAIL_MOCK=0\nMAIL_LABEL_WRITES=0\n" + IMAP_LINES)
ok(rc == 0 and text.splitlines() == [SKIP_LABELS, "reset-labels: put 0 archived mails back in the inbox (1 not found yet, kept for the next reset)"]
   and records("mail-archive-log.jsonl", "gmid")[0]["misses"] == 2 and not [x for x in c if "STORE" in x],
   f"a second run looks for it again, touches nothing: {text!r}")
rc, text, c = reset("MAIL_MOCK=0\nMAIL_LABEL_WRITES=0\n" + IMAP_LINES)
ok(rc == 0 and text.splitlines() == [SKIP_LABELS, "reset-labels: put 0 archived mails back in the inbox (1 not found in 3 resets, dropped from the log)"]
   and not exists("mail-archive-log.jsonl") and G.msgs[gone]["where"] == "trash", f"after 3 misses it leaves the log: {text!r}")
n5 = len(G.cmds)
rc, text, c = reset("MAIL_MOCK=0\nMAIL_LABEL_WRITES=0\n" + IMAP_LINES)
ok(rc == 0 and text == SKIP_LABELS and len(G.cmds) == n5, f"then a run has nothing to do and opens no connection: {text!r}")
print("-- --reset-labels with labels on: archives back first, then the labels off")
os.environ.update(IMAP_HOST="imap.example", IMAP_USER=ME, IMAP_PASS="abcd efgh ijkl mnop")   # the bridge's own
gw.CACHE.update(t=0.0, err=None)
inbox(gw)
gw.CACHE["t"] = time.time()
code, b = archive(gw, f"u{G.uid_in('inbox', g9)}", "newsletter")
ok(code == 200 and not G.uid_in("inbox", g9), f"u9's mail archived again (under its new UID): {b}")
rc, text, c = reset("MAIL_MOCK=0\nMAIL_LABEL_WRITES=1\n" + IMAP_LINES)
lines = text.splitlines()
ok(rc == 0 and lines[0] == "reset-labels: put 1 archived mails back in the inbox" and lines[1].startswith("reset-labels: took ")
   and "newsletter" in lines[1], f"restore, then labels: {lines}")
ok(G.uid_in("inbox", g9) and not [n for n in G.msgs[g9]["labels"] if n.startswith("House/")],
   "the restored mail is back in INBOX and its House label came off with the others")
print("-- --reset-labels: mock, and no mail.env")
with open(f"{st}/mail-archive-log.jsonl", "w") as f:
    f.write(json.dumps({"id": "u9", "gmid": str(g9)}) + "\n")
with open(f"{st}/mail-drafts.json", "w") as f:
    json.dump([{"t": NOW, "id": "m1", "label": "bill", "chars": 5}], f)
n6 = len(G.cmds)
rc, text, c = reset("MAIL_MOCK=1\nMAIL_LABEL_WRITES=1\n" + IMAP_LINES)
ok(rc == 0 and text.splitlines() == [
    "skip: MAIL_MOCK is 1 (Gmail left as it is; the draft and archive logs are kept for a live reset)",
    "reset-labels: cleared 1 local drafts and 0 local archives (this machine only)"]
   and len(G.cmds) == n6 and exists("mail-archive-log.jsonl") and not exists("mail-drafts.json"),
   f"MAIL_MOCK=1: Gmail untouched and its logs kept; the local notes cleared: {text!r}")
os.remove(f"{st}/mail-archive-log.jsonl")
os.remove(envf)
with open(f"{st}/mail-archived.json", "w") as f:
    json.dump({"m3": {"t": NOW, "label": "newsletter", "uidvalidity": None}}, f)
out = io.StringIO()
with contextlib.redirect_stdout(out):
    rc = gw.reset_labels(envf)
ok(rc == 0 and out.getvalue().splitlines() == [f"skip: no {envf}", "reset-labels: cleared 0 local drafts and 1 local archives (this machine only)"]
   and not exists("mail-archived.json"), f"no mail.env (a mock install): the local notes still go: {out.getvalue().strip()!r}")
clean()

# ================================================================ lost replies, refusals, logs
print("-- a lost reply, a refusal, a log that can't be written; a reset finds them all")
fill()
clean()
os.environ.update(IMAP_HOST="imap.example", IMAP_USER=ME, IMAP_PASS="abcd efgh ijkl mnop")
lw = load(MAIL_MOCK="0", MAIL_TRAP="1", MAIL_DRAFT_WRITES="1", MAIL_ARCHIVE_WRITES="1")
inbox(lw)
lw.CACHE["t"] = time.time()
g9, g33, g35 = (G.maps["inbox"][u] for u in (9, 33, 35))
ok(archive(lw, "u35", "newsletter")[0] == 200, "u35 archived in Gmail")
os.rename(f"{st}/mail-archive-log.jsonl", f"{st}/mail-archive-log.jsonl.reset.5")   # a reset that was killed mid-run
G.lose = "STORE"
code, b = archive(lw, "u9", "newsletter")
ok(code == 502 and 9 not in G.maps["inbox"] and G.lose is None
   and [(r["id"], r["state"]) for r in records("mail-archive-log.jsonl", "gmid")] == [("u9", "pending")],
   f"the STORE landed but its reply was lost: 502, archived in Gmail all the same, and its pending line is in the log: {code} {b}")
code, b = archive(lw, "u9", "newsletter")
ok((code, b) == (200, {"archived": True, "id": "u9", "label": "newsletter", "where": "gmail", "unchanged": True}),
   f"the agent's retry: 200 unchanged, not a 404 (the log knew): {code} {b}")
label(lw, "u33", "newsletter")                   # label writes off: kept on this machine
G.refuse = "STORE"
n0 = len(G.cmds)
code, b = archive(lw, "u33", "newsletter")
G.refuse = None
ok(code == 502 and 33 in G.maps["inbox"] and records("mail-archive-log.jsonl", "gmid")[-1] == {
    "t": NOW, "id": "u33", "uid": "33", "uidvalidity": "5", "label": "newsletter", "gmid": str(g33), "state": "failed"},
   f"Gmail refused the STORE: 502, still in the inbox, logged as failed: {code} {b}")
os.rename(f"{st}/mail-archive-log.jsonl", f"{st}/held.jsonl")
os.mkdir(f"{st}/mail-archive-log.jsonl")            # a log that can't be written
n0 = len(G.cmds)
code, b = archive(lw, "u33", "newsletter")
ok((code, b) == (502, {"error": "the bridge cannot write its archive log, so nothing was archived"})
   and not stores(n0) and 33 in G.maps["inbox"], f"no archive log, no archive: 502 before any STORE: {code} {b}")
os.rmdir(f"{st}/mail-archive-log.jsonl")
os.rename(f"{st}/held.jsonl", f"{st}/mail-archive-log.jsonl")
G.lose = "APPEND"
code, b = draft(lw, "u12", "personal", "Lovely photos!")
first = [r for r in records("mail-draft-log.jsonl", "msgid")]
ok(code == 502 and sum(m["where"] == "drafts" for m in G.msgs.values()) == 1 and len(first) == 1
   and first[0]["state"] == "pending" and "draft_uid" not in first[0],
   f"the APPEND landed but its reply was lost: 502, the draft is in Gmail, its Message-ID in the log (no UID): {code} {b}")
ok(draft(lw, "u12", "personal", "Lovely photos!")[0] == 200 and sum(m["where"] == "drafts" for m in G.msgs.values()) == 2,
   "the agent's retry saves a second draft")
os.rename(f"{st}/mail-draft-log.jsonl", f"{st}/held.jsonl")
os.mkdir(f"{st}/mail-draft-log.jsonl")
na = len(G.appended)
code, b = draft(lw, "u16", "school", "Noted.")
ok((code, b) == (502, {"error": "the bridge cannot write its draft log, so nothing was saved"}) and len(G.appended) == na,
   f"no draft log, no draft: 502 before any APPEND: {code} {b}")
os.rmdir(f"{st}/mail-draft-log.jsonl")
os.rename(f"{st}/held.jsonl", f"{st}/mail-draft-log.jsonl")
LATE = {"t": NOW, "id": "u16", "uid": "16", "uidvalidity": "5", "label": "school", "chars": 6,
        "msgid": "<late@example.com>", "state": "pending"}


def meanwhile(cmd, args):
    """The running bridge logs a draft while the reset moves its drafts: one line to the log, and
    one to the copy the reset took (it opened the log just before the rename)."""
    if args.startswith("MOVE"):
        with open(f"{st}/mail-draft-log.jsonl", "a") as f:
            f.write(json.dumps(LATE) + "\n")
        copy = [n for n in os.listdir(st) if n.startswith("mail-draft-log.jsonl.reset.")]
        with open(f"{st}/{copy[0]}", "a") as f:
            f.write(json.dumps({**LATE, "msgid": "<late2@example.com>"}) + "\n")


G.blind, G.hook = {"X-HOUSE-DRAFT"}, meanwhile     # Gmail's index hasn't got the custom header yet
rc, text, c = reset("MAIL_MOCK=0\nMAIL_LABEL_WRITES=0\n" + IMAP_LINES, mod=lw)
G.blind, G.hook = set(), None
ok(rc == 0 and text.splitlines() == [SKIP_LABELS, "reset-labels: moved 2 House drafts to Trash",
                                     "reset-labels: put 2 archived mails back in the inbox"], f"counts: {text!r}")
ok(not [m for m in G.msgs.values() if m["where"] == "drafts"] and sum(m["where"] == "trash" for m in G.msgs.values()) == 2,
   "both drafts went to Trash with SEARCH HEADER X-House-Draft finding nothing: one by its APPENDUID, one by its Message-ID")
ok(any(x.startswith('UID SEARCH HEADER Message-ID "<') for x in c) and any(x.startswith("UID FETCH") and "X-HOUSE-DRAFT" in x for x in c),
   "the draft whose reply was lost was found by a Message-ID search, then its X-House-Draft header checked")
ok(G.uid_in("inbox", g9) and G.uid_in("inbox", g35) and G.uid_in("inbox", g33),
   "u9 (lost reply) and u35 (from the killed run's copy) are back in the inbox; u33 never left it")
ok(f"UID SEARCH X-GM-MSGID {g33}" not in c and not [x for x in c if x.startswith("UID STORE") and str(G.uid_in("all", g33)) in x.split()[2].split(",")],
   "the archive Gmail refused is dropped without a search or a STORE")
ok(not exists("mail-archive-log.jsonl") and not [n for n in os.listdir(st) if ".reset." in n],
   "the archive log and both copies are gone")
ok(records("mail-draft-log.jsonl", "msgid") == [LATE, {**LATE, "msgid": "<late2@example.com>"}],
   f"the two lines the bridge added during the reset are kept, with no miss counted: {jlines('mail-draft-log.jsonl')}")
for n in (1, 2):
    rc, text, c = reset("MAIL_MOCK=0\nMAIL_LABEL_WRITES=0\n" + IMAP_LINES, mod=lw)
    ok(rc == 0 and text.splitlines() == [SKIP_LABELS, "reset-labels: moved 0 House drafts to Trash (2 not found yet, kept for the next reset)"]
       and [r.get("misses") for r in records("mail-draft-log.jsonl", "msgid")] == [n, n] and not [x for x in c if "MOVE" in x],
       f"reset {n + 1}: two logged drafts not found, kept for the next reset ({n} misses): {text!r}")
rc, text, c = reset("MAIL_MOCK=0\nMAIL_LABEL_WRITES=0\n" + IMAP_LINES, mod=lw)
ok(rc == 0 and text.splitlines() == [SKIP_LABELS, "reset-labels: moved 0 House drafts to Trash (2 not found in 3 resets, dropped from the log)"]
   and not exists("mail-draft-log.jsonl"), f"reset 4: dropped after 3 misses: {text!r}")
ok(lw.refusal({"urgent", "newsletter"}, "newsletter", lw.NO_ARCHIVE, "archives") == "also labelled urgent: never archives urgent mail"
   and lw.refusal({"personal", "newsletter"}, "personal", lw.NO_DRAFT, "drafts a reply to")
   == "also labelled newsletter: never drafts a reply to newsletter mail"
   and lw.refusal({"bill"}, "bill", lw.NO_DRAFT, "drafts a reply to") is None
   and lw.refusal({"bill", "school"}, "bill", lw.NO_ARCHIVE, "archives") is None,
   "refusal(): any never-label anywhere in the merged view refuses; other labels alongside do not")
clean()

# ================================================================ the source
print("-- the bridge source")
with open(os.path.join(BIN, "mail-bridge.py")) as f:
    src = f.read()
ok(not re.search(r"\bsmtplib\b|\.sendmail\(|\.send_message\(|SMTP\(", src), "no SMTP anywhere: the bridge can't send")
ok(not re.search(r"(?i)HEADER\.FIELDS[^\n]*REPLY-TO|\[.Reply-To.\]|get\(.Reply-To.", src),
   "Reply-To is never fetched or read")
tree = ast.parse(src)
fn = {n.name: ast.get_source_segment(src, n) for n in tree.body if isinstance(n, ast.FunctionDef)}
ok('select("INBOX", readonly=True)' in fn["gmail_draft"] and "BODY.PEEK[HEADER.FIELDS" in fn["fetch_headers"],
   "a draft reads the original with EXAMINE and BODY.PEEK only")
ok('log("draft failed:", type(e).__name__)' in fn["draft_mail"] and "str(e)" not in fn["draft_mail"]
   and "str(e)" not in fn["gmail_draft"], "a failed draft logs the error type only")
ok("parseaddr" in fn["reply_address"] and "REPLY_ADDR.fullmatch" in fn["reply_address"] and "own_address()" in fn["reply_address"],
   "To is one plain address from From, never the account's own")
with open(os.path.join(unitlib.REPO, "setup", "env", "mail.env.example")) as f:
    envx = f.read()
ok(re.search(r"^MAIL_DRAFT_WRITES=0$", envx, re.M) and re.search(r"^MAIL_ARCHIVE_WRITES=0$", envx, re.M),
   "mail.env.example ships MAIL_DRAFT_WRITES=0 and MAIL_ARCHIVE_WRITES=0")
ok("\u2014" not in src and "\u2014" not in envx, "no em dashes")

if not all(R):
    print(f"FAIL {R.count(False)} of {len(R)} checks failed")
    sys.exit(1)
print(f"ALL PASS ({len(R)} checks)")
