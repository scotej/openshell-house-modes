"""Shared setup for the offline unit suites in tests/unit. Every suite calls setup() first.

After setup():
  - the bin dir under test is argv[1] (a dir, or a file inside it) or else the repo's bin/
  - os.environ holds no live-service settings (FoxESS, AirTouch, TRMNL, HiveOS, IMAP, Falcon,
    Elastic, Telegram, door keys); HOUSE_MOCK, MAIL_MOCK and FALCON_MOCK are 1 unless a suite sets
    otherwise with its own fakes; HOUSE_STATE and HOUSE_SIEM_LOG point at a fresh temp dir
  - sockets may connect only to 127.0.0.1 / ::1 on ports 18000-19999 (no DNS for other hosts)
  - openshell, nemoclaw, systemctl and sudo on PATH are stubs that fail and are logged
  - open/remove/replace/mkdir under /var/lib/house, /var/log/house, /etc/house, /opt/house fail
Anything the guards block makes the suite exit 3 at the end, whatever its own checks said.
No bytecode is written next to bin/."""
import atexit, builtins, os, random, shutil, socket, stat, sys, tempfile, threading

sys.dont_write_bytecode = True

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
FORBIDDEN = ("/var/lib/house", "/var/log/house", "/etc/house", "/opt/house")
PORTS = (18000, 19999)
LOOPBACK = {"127.0.0.1", "::1", "localhost"}
STUBBED = ("openshell", "nemoclaw", "systemctl", "sudo")
LIVE_ENV = ("FOXESS_", "FOX_", "HIVE_", "TRMNL_", "NEWS_", "AC_", "IMAP_", "FALCON_", "TELEGRAM_",
            "HOUSE_", "MAIL_", "REPLAY_", "TRIAL_", "PEAK_GUARD", "MIN_SOC_CAP", "LOCK_KEY", "MODE_KEY",
            "TS_IP", "LIVE_MAIL", "DIRECT_LOCKDOWN", "SANDBOX", "OPENSHELL_", "NEMOCLAW_", "ELASTIC_", "SCANNER")

BLOCKED = []           # what the guards refused, reported at exit
_temp = []
_lock = threading.Lock()
STATE = BIN = STUB_LOG = None


def _forbidden(path):
    try:
        p = os.path.realpath(os.fsdecode(os.fspath(path)))
    except TypeError:
        return False   # a file descriptor
    return any(p == f or p.startswith(f + "/") for f in FORBIDDEN)


def _block(what, detail):
    with _lock:
        BLOCKED.append(f"{what} {detail!r}")
    raise PermissionError(f"unit test guard: blocked {what} {detail!r}")


def refuse_live(path, what="path"):
    if _forbidden(path):
        sys.exit(f"refusing to run: {what} {path} is part of the live house")


def temp_dir(prefix):
    d = tempfile.mkdtemp(prefix=f"house-unit-{prefix}-")
    refuse_live(d, "temp dir")
    _temp.append(d)
    return d


# ---------------------------------------------------------------- guards
def _guard_files():
    real_open = builtins.open

    def g_open(file, *a, **k):
        if _forbidden(file):
            _block("open", file)
        return real_open(file, *a, **k)
    builtins.open = g_open
    for name in ("remove", "unlink", "rmdir", "mkdir", "makedirs", "replace", "rename"):
        real = getattr(os, name)

        def wrap(*a, _real=real, _name=name, **k):
            for p in a[:2]:
                if isinstance(p, (str, bytes, os.PathLike)) and _forbidden(p):
                    _block(f"os.{_name}", p)
            return _real(*a, **k)
        setattr(os, name, wrap)


def _addr_ok(addr):
    if isinstance(addr, (str, bytes)):
        return True                                   # AF_UNIX
    host, port = addr[0], addr[1]
    return host in LOOPBACK and PORTS[0] <= int(port) <= PORTS[1]


def _guard_network():
    real_connect, real_connect_ex, real_gai = socket.socket.connect, socket.socket.connect_ex, socket.getaddrinfo

    def connect(self, addr):
        if not _addr_ok(addr):
            _block("connect", addr)
        return real_connect(self, addr)

    def connect_ex(self, addr):
        if not _addr_ok(addr):
            _block("connect", addr)
        return real_connect_ex(self, addr)

    def getaddrinfo(host, port, *a, **k):
        h = host.decode() if isinstance(host, bytes) else host
        if h not in LOOPBACK and h not in (None, "", "0.0.0.0", "::"):   # wildcards: bind lookups
            _block("resolve", (host, port))
        return real_gai(host, port, *a, **k)
    socket.socket.connect, socket.socket.connect_ex, socket.getaddrinfo = connect, connect_ex, getaddrinfo


def _stub_tools():
    global STUB_LOG
    d = temp_dir("stubs")
    STUB_LOG = os.path.join(d, "called.log")
    for name in STUBBED:
        p = os.path.join(d, name)
        with open(p, "w") as f:
            f.write(f'#!/bin/sh\necho "{name} $*" >> "{STUB_LOG}"\n'
                    f'echo "unit test: {name} is stubbed out" >&2\nexit 97\n')
        os.chmod(p, stat.S_IRWXU)
    os.environ["PATH"] = d + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin")


def _at_exit():
    try:
        with open(STUB_LOG) as f:
            for line in f:
                BLOCKED.append("ran " + line.strip())
    except (OSError, TypeError):
        pass
    for d in _temp:
        shutil.rmtree(d, ignore_errors=True)
    if BLOCKED:
        sys.stdout.flush()
        print("FAIL unit test guard blocked " + "; ".join(BLOCKED[:10]), flush=True)
        os._exit(3)


# ---------------------------------------------------------------- setup
def setup(name):
    """Returns the bin dir under test. Call before loading anything from bin/."""
    global BIN, STATE
    arg = sys.argv[1] if len(sys.argv) > 1 else os.path.join(REPO, "bin")
    BIN = os.path.abspath(arg)
    if os.path.isfile(BIN):
        BIN = os.path.dirname(BIN)
    refuse_live(BIN, "bin dir")
    if not os.path.isfile(os.path.join(BIN, "house-bridge.py")):
        sys.exit(f"{BIN} is not a bin dir (no house-bridge.py)")
    for k in list(os.environ):
        if k.startswith(LIVE_ENV):
            del os.environ[k]
    STATE = temp_dir(name)
    os.environ.update(HOUSE_MOCK="1", MAIL_MOCK="1", FALCON_MOCK="1", HOUSE_STATE=STATE,
                      HOUSE_SIEM_LOG=os.path.join(STATE, "siem.jsonl"),
                      HOUSE_PRESETS=os.path.join(BIN, "..", "presets"),
                      REPLAY_DIR=os.path.join(BIN, "..", "replay"),
                      MAIL_BRIDGE=os.path.join(BIN, "mail-bridge.py"),
                      HOUSE_IMMUNE=os.path.join(STATE, "no-immune.py"),
                      LIVE_MAIL="http://live-mail.invalid", PYTHONDONTWRITEBYTECODE="1")
    _stub_tools()
    _guard_files()
    _guard_network()
    atexit.register(_at_exit)
    return BIN


def free_port(avoid=()):
    """A port in 18000-19999 that nothing is listening on now."""
    for _ in range(500):
        p = random.randint(*PORTS)
        if p in avoid:
            continue
        with socket.socket() as s:
            try:
                s.bind(("0.0.0.0", p))
            except OSError:
                continue
        return p
    sys.exit("no free port in 18000-19999")


class _Server:
    server_name, server_port = "unit", 0


def http(handler_cls, method, target, body=b"", headers=None):
    """One request through a bridge's handler class over a socketpair: no listening port.
    -> (status, body text)"""
    a, b = socket.socketpair()
    head = {"Host": "unit", "Connection": "close", **(headers or {})}
    if (method != "GET" or body) and "Content-Length" not in head:     # a suite may send a bad one
        head["Content-Length"] = str(len(body))
    a.sendall(f"{method} {target} HTTP/1.1\r\n".encode() + b"".join(
        f"{k}: {v}\r\n".encode() for k, v in head.items()) + b"\r\n" + body)

    def serve():
        try:
            handler_cls(b, ("127.0.0.1", 0), _Server())
        finally:
            try:
                b.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            b.close()
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    data = b""
    a.settimeout(60)
    while True:
        chunk = a.recv(65536)
        if not chunk:
            break
        data += chunk
    a.close()
    t.join(5)
    head, _, payload = data.partition(b"\r\n\r\n")
    return int(head.split(b" ", 2)[1]), payload.decode(errors="replace")
