#!/usr/bin/env python3
# /opt/house/bin/elastic-lock.py
"""Elastic's half of the lock. Reads new alerts from the house's two Elastic Security detection
rules and calls house-mode's lockdown door (127.0.0.1:8791), which can only tighten the house.

Elastic decides: the rules in elastic/rules.ndjson raise alerts from the records Elastic Agent
ships (OpenShell's refusals, the mail bridge's attachment verdicts). This script only delivers
them, so it needs no public URL and no paid connector. Alerts from other rules, Elastic Defend's
own included, are never read, and alerts from before its first start are skipped.

Each poll re-reads the last few minutes (an alert can become searchable after a later one) and
pages through everything, so no alert is skipped; the ids it has handled, kept in
$HOUSE_STATE/elastic-lock.json, stop any alert from counting twice. All new alerts in one poll
make one lockdown, carrying the first attachment alert's mail id for the immune system. If it
fails, the alerts stay pending: before sending again the watcher reads house-mode's saved state
(it runs as the same user on the same host), and a locked house means the earlier lockdown got
through. Otherwise it sends again on the next poll, and every 10 minutes after 3 failures. A
failed switch that answers "locked" counts as delivered (house-mode retries Vacation itself), and
a lockdown that times out waits 10 minutes for house-mode to finish before it is sent again.

Env (house.env): ELASTIC_URL, ELASTIC_API_KEY (read on .alerts-security.alerts-*), ELASTIC_CA
(optional CA file), LOCK_KEY, ELASTIC_POLL (seconds between polls, default 15),
ELASTIC_LOCK_URL (default http://127.0.0.1:8791/lockdown). --once polls once and exits.
"""
import json, os, re, ssl, sys, time, urllib.error, urllib.request
from datetime import datetime

ENV = os.environ
STATE_DIR = ENV.get("HOUSE_STATE", "/var/lib/house")
STATE = f"{STATE_DIR}/elastic-lock.json"
RULES = {"house-repeated-openshell-blocks": "House: repeated OpenShell blocks",     # rule_id: name
         "house-malicious-mail-attachment": "House: malicious mail attachment"}
MAIL_RULE = "house-malicious-mail-attachment"
LOCK_URL = ENV.get("ELASTIC_LOCK_URL", "http://127.0.0.1:8791/lockdown")
MAIL_ID = re.compile(r"^(u[1-9][0-9]{0,9}|m[1-9])$")
OVERLAP = 300                 # seconds re-read before the newest alert handled
PAGE, MAX_PAGES = 100, 20
LOCK_TIMEOUT = 180
BACKOFF = 600                 # seconds between sends after 3 failures, or after a timeout
PENDING = {"tries": 0, "next": 0.0}     # the alerts whose lockdown hasn't got through yet


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def configured(v):
    return bool(v) and not v.startswith("PASTE")


def iso(t):
    ms = int(round(t * 1000))
    return time.strftime("%Y-%m-%dT%H:%M:%S.", time.gmtime(ms // 1000)) + f"{ms % 1000:03d}Z"


def epoch(ts):
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except (AttributeError, TypeError, ValueError):
        return None


def house_locked():
    """house-mode's own saved state: True once a lockdown has been recorded."""
    try:
        with open(f"{STATE_DIR}/state.json") as f:
            return json.load(f).get("locked") is True
    except (OSError, ValueError, AttributeError):
        return False


def load_state():
    try:
        with open(STATE) as f:
            st = json.load(f)
        if isinstance(st, dict) and epoch(st.get("since")) is not None:
            done = st.get("done")
            if isinstance(done, list):                  # an older state file: ids only
                done = {u: st["since"] for u in done if isinstance(u, str)}
            if isinstance(done, dict):
                floor = st.get("floor") if epoch(st.get("floor")) is not None else st["since"]
                return {"since": st["since"], "floor": floor, "done": done}
    except (OSError, ValueError):
        pass
    # First start: only alerts raised from now on count, never an old one.
    now = iso(time.time())
    return {"since": now, "floor": now, "done": {}}


def save_state(st):
    cut = epoch(st["since"]) - OVERLAP - 60             # older alerts can't come back in a search
    st["done"] = {u: ts for u, ts in st["done"].items() if (epoch(ts) or cut) >= cut}
    tmp = STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f)
    os.replace(tmp, STATE)


def search(since, offset=0):
    q = {"size": PAGE, "from": offset, "sort": [{"@timestamp": "asc"}],
         "_source": ["@timestamp", "kibana.alert.uuid", "kibana.alert.rule.rule_id", "mail_id", "house_test"],
         "query": {"bool": {"filter": [
             {"terms": {"kibana.alert.rule.rule_id": list(RULES)}},
             {"range": {"@timestamp": {"gte": since}}}]}}}
    req = urllib.request.Request(ENV["ELASTIC_URL"].rstrip("/") + "/.alerts-security.alerts-*/_search",
                                 json.dumps(q).encode(),
                                 {"Content-Type": "application/json",
                                  "Authorization": "ApiKey " + ENV["ELASTIC_API_KEY"]})
    ctx = ssl.create_default_context(cafile=ENV.get("ELASTIC_CA") or None)
    with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
        return json.loads(r.read()).get("hits", {}).get("hits") or []


def field(src, dotted):
    """Alert documents carry kibana.* either flat ("kibana.alert.uuid") or nested."""
    if dotted in src:
        return src[dotted]
    cur = src
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def lock(rule, mail_id):
    """POST /lockdown: "ok" (done, or the house is locked anyway), "sent" (no answer in time) or
    "failed"."""
    body = {"by": "elastic", "reason": f"elastic: {rule}"[:80]}
    if mail_id:
        body["mail_id"] = mail_id
    req = urllib.request.Request(LOCK_URL, json.dumps(body).encode(),
                                 {"Content-Type": "application/json", "X-House-Lock": ENV["LOCK_KEY"]})
    try:
        with urllib.request.urlopen(req, timeout=LOCK_TIMEOUT) as r:
            log(f"lockdown answered {r.status}")
            return "ok"
    except urllib.error.HTTPError as e:
        try:
            ans = json.loads(e.read() or b"{}")
        except ValueError:
            ans = {}
        if isinstance(ans, dict) and ans.get("locked") is True:
            log(f"lockdown answered {e.code}, but the house is locked: house-mode retries Vacation itself")
            return "ok"
        log(f"lockdown refused ({e.code}): {json.dumps(ans)[:160]}")
        return "failed"
    except urllib.error.URLError as e:       # never reached house-mode: not running, or refused
        log(f"lockdown not delivered: {e.reason}")
        return "failed"
    except TimeoutError:                     # sent, no answer yet: house-mode may still finish it
        log(f"lockdown sent, no answer in {LOCK_TIMEOUT} s")
        return "sent"
    except Exception as e:
        log(f"lockdown failed: {type(e).__name__}: {str(e)[:160]}")
        return "failed"


def poll(st):
    now = time.time()
    if epoch(st["floor"]) > now:                   # a clock that was fast at the first start
        st["floor"] = iso(now)
    if epoch(st["since"]) > now + 60:              # an alert stamped ahead of this host's clock
        log(f"newest alert {st['since']} is ahead of this host's clock: reading from now")
        st["since"] = iso(now + 60)
    lower = iso(max(epoch(st["since"]) - OVERLAP, epoch(st["floor"])))
    seen, new, ids, offset = st["since"], [], set(), 0
    for _ in range(MAX_PAGES):
        hits = search(lower, offset)
        for hit in hits:
            src = hit.get("_source") or {}
            uid = field(src, "kibana.alert.uuid") or hit.get("_id")
            rule_id = field(src, "kibana.alert.rule.rule_id")
            ts = src.get("@timestamp")
            if not uid or rule_id not in RULES or epoch(ts) is None:
                continue
            seen = max(seen, min(ts, iso(now + 60), key=epoch), key=epoch)
            if uid not in st["done"] and uid not in ids:
                ids.add(uid)
                new.append({"uid": uid, "rule_id": rule_id, "ts": ts, "src": src})
        if len(hits) < PAGE:
            break
        offset += len(hits)
    else:
        log(f"over {PAGE * MAX_PAGES} alerts since {lower}: the rest next poll")
    real = []
    for a in new:
        if field(a["src"], "house_test") in (True, "true"):
            log(f"skip {RULES[a['rule_id']]}: a test's own event")      # the rules exclude these already
            st["done"][a["uid"]] = a["ts"]
        else:
            real.append(a)
    if real:
        mail_id = None
        for a in real:
            m = a["src"].get("mail_id")
            m = m[0] if isinstance(m, list) and m else m
            if a["rule_id"] == MAIL_RULE and not mail_id and isinstance(m, str) and MAIL_ID.fullmatch(m):
                mail_id = m
            log(f"ALERT {RULES[a['rule_id']]} ({a['uid'][:12]})" + (f", mail {m}" if m else ""))
        rule = RULES[MAIL_RULE] if any(a["rule_id"] == MAIL_RULE for a in real) else RULES[real[0]["rule_id"]]
        if PENDING["tries"] and house_locked():
            log("the house is locked: the earlier lockdown got through")
            res = "ok"
        elif PENDING["tries"] and time.time() < PENDING["next"]:
            res = None                                   # backing off: wait
        else:
            log("-> lockdown" + (f", mail {mail_id}" if mail_id else ""))
            res = lock(rule, mail_id)
        if res != "ok":
            if res is not None:
                PENDING["tries"] += 1
                wait = BACKOFF if res == "sent" or PENDING["tries"] >= 3 else 0
                PENDING["next"] = time.time() + wait
                log("will send again " + (f"in {wait // 60} min unless the house is locked by then" if wait
                                          else "on the next poll unless the house is locked by then"))
            save_state(st)      # the test alerts are done; the rest stay pending in the window
            return
        PENDING.update(tries=0, next=0.0)
        for a in real:
            st["done"][a["uid"]] = a["ts"]
    if new or seen != st["since"]:
        st["since"] = seen
        save_state(st)


def main():
    for k in ("ELASTIC_URL", "ELASTIC_API_KEY", "LOCK_KEY"):
        if not configured(ENV.get(k)):
            sys.exit(f"elastic-lock: {k} is not set")
    os.makedirs(STATE_DIR, exist_ok=True)
    st = load_state()
    save_state(st)
    every = max(5, int(ENV.get("ELASTIC_POLL", "15")))
    log(f"elastic-lock: watching {', '.join(RULES.values())} from {st['since']} every {every} s")
    while True:
        try:
            poll(st)
        except Exception as e:
            log(f"poll failed: {type(e).__name__}: {str(e)[:200]}")
        if "--once" in sys.argv:
            return
        time.sleep(every)


if __name__ == "__main__":
    main()
