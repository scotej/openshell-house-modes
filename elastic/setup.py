#!/usr/bin/env python3
"""Set up the Elastic option in your Elastic Stack (9.5 or later, free Basic licence is enough).

  python3 elastic/setup.py --es https://ES:9200 --kibana https://KIBANA:5601 [--ca http_ca.crt]

Asks for the elastic user's password (or reads ELASTIC_PASSWORD; ELASTIC_USERNAME picks another
user with the rights to manage Fleet, rules and API keys). The rules then run as that user.
Safe to run again: it adds the agent policy and its integrations only if they are missing (and
turns sample upload back off if it was turned on), rewrites the ingest pipeline and the two rules
(so edits made to those rules in Kibana are reset), and keeps an active read key: --new-key makes
a new one and invalidates the old.

1. Ingest pipeline house-jsonl: each record's own time becomes @timestamp, so shipping old lines
   never looks like a fresh attack.
2. Fleet agent policy (--policy, default "house") with Elastic Defend (NGAV preset: malware
   protection in prevent mode, scanning files as they are written; sample upload to Elastic off)
   and two Custom Logs integrations that ship --log-dir's ocsf.jsonl and house.jsonl.
   --no-defend leaves Defend out (logs only).
3. The two detection rules in elastic/rules.ndjson.
4. An API key that can only read the alert indices, written to --key-out (0600) as the
   ELASTIC_API_KEY= line for /etc/house/house.env.
Then it prints the command that installs Elastic Agent on the house host with this policy.
"""
import argparse, base64, getpass, json, os, ssl, sys, urllib.error, urllib.parse, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
PIPELINE = {
    "description": "openshell-house-modes: @timestamp from the record's own time (epoch ms)",
    "processors": [{"date": {"field": "time", "formats": ["UNIX_MS"], "target_field": "@timestamp",
                             "if": "ctx.time != null", "ignore_failure": True}}],
}
PARSERS = '- ndjson:\n    target: ""\n    overwrite_keys: true\n    add_error_key: true\n'
LOGS = (("ocsf", "ocsf.jsonl", "house.ocsf"), ("events", "house.jsonl", "house.events"))
KEY_ROLE = {"house-elastic": {"cluster": [], "indices": [
    {"names": [".alerts-security.alerts-*", "logs-endpoint.alerts-*"], "privileges": ["read"]}]}}


class Api:
    def __init__(self, base, auth, ctx, kibana=False):
        self.base, self.auth, self.ctx, self.kibana = base.rstrip("/"), auth, ctx, kibana

    def __call__(self, method, path, body=None, raw=None, ctype="application/json", ok=(200,)):
        h = {"Authorization": self.auth, "Content-Type": ctype}
        if self.kibana:
            h.update({"kbn-xsrf": "true", "Elastic-Api-Version": "2023-10-31"})
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(self.base + path, data, h, method=method)
        try:
            with urllib.request.urlopen(req, timeout=180, context=self.ctx) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            text = e.read().decode("utf-8", "replace")
            if e.code in ok:
                return e.code, json.loads(text or "{}")
            sys.exit(f"{method} {path} -> {e.code}: {text[:400]}")


def latest(kb, pkg):
    _, d = kb("GET", f"/api/fleet/epm/packages/{pkg}")
    item = d["item"]
    if item.get("status") != "installed":
        kb("POST", f"/api/fleet/epm/packages/{pkg}/{item['version']}", {"force": True})
        print(f"  installed package {pkg} {item['version']}")
    return item["version"]


def agent_policy(kb, name):
    q = urllib.parse.quote(f'ingest-agent-policies.name:"{name}"')
    _, d = kb("GET", f"/api/fleet/agent_policies?kuery={q}")
    for p in d.get("items", []):
        if p["name"] == name:
            print(f"  agent policy '{name}' exists")
            return p["id"]
    _, d = kb("POST", "/api/fleet/agent_policies?sys_monitoring=false",
              {"name": name, "namespace": "default", "monitoring_enabled": ["logs"]})
    print(f"  agent policy '{name}' created")
    return d["item"]["id"]


def package_policies(kb, policy_id):
    q = urllib.parse.quote(f'ingest-package-policies.policy_ids:"{policy_id}"')
    _, d = kb("GET", f"/api/fleet/package_policies?perPage=100&kuery={q}")
    return {p["name"]: p["id"] for p in d.get("items", [])}


def no_samples(kb, item):
    """Turn off Defend's upload of malware samples to Elastic: the attachments are your mail."""
    pol = item["inputs"][0]["config"]["policy"]["value"]
    pol["linux"].setdefault("advanced", {}).setdefault("alerts", {})["sample_collection"] = False
    body = {k: item[k] for k in ("name", "namespace", "policy_id", "enabled", "package", "inputs") if k in item}
    for inp in body["inputs"]:
        inp.pop("compiled_input", None)
    kb("PUT", f"/api/fleet/package_policies/{item['id']}", body)
    return pol


def samples_off(item):
    try:
        return item["inputs"][0]["config"]["policy"]["value"]["linux"]["advanced"]["alerts"]["sample_collection"] is False
    except (KeyError, IndexError, TypeError):
        return False


def add_defend(kb, policy_id, name, have):
    if name in have:
        _, d = kb("GET", f"/api/fleet/package_policies/{have[name]}")
        if samples_off(d["item"]):
            return print(f"  {name} exists, sample upload off")
        no_samples(kb, d["item"])
        _, d = kb("GET", f"/api/fleet/package_policies/{have[name]}")
        return print(f"  {name} exists: sample upload turned off again ({'checked' if samples_off(d['item']) else 'NOT confirmed, check it in Fleet'})")
    v = latest(kb, "endpoint")
    _, d = kb("POST", "/api/fleet/package_policies", {
        "name": name, "namespace": "default", "policy_id": policy_id, "enabled": True,
        "package": {"name": "endpoint", "version": v},
        "inputs": [{"type": "ENDPOINT_INTEGRATION_CONFIG", "enabled": True, "streams": [],
                    "config": {"_config": {"value": {"type": "endpoint", "endpointConfig": {"preset": "NGAV"}}}}}]})
    item = d["item"]
    # Kibana fills in the NGAV defaults; then turn off sample upload.
    pol = no_samples(kb, item)
    _, d = kb("GET", f"/api/fleet/package_policies/{item['id']}")
    m = pol["linux"]["malware"]
    print(f"  {name} added: Linux malware {m['mode']}, scan on write {m.get('on_write_scan')}, "
          f"sample upload {'off' if samples_off(d['item']) else 'NOT confirmed off, check it in Fleet'}")


def add_logs(kb, policy_id, policy, log_dir, have):
    v = latest(kb, "filestream")
    for short, file, dataset in LOGS:
        name = f"house-{short} ({policy})"
        if name in have:
            print(f"  {name} exists")
            continue
        kb("POST", "/api/fleet/package_policies", {
            "name": name, "namespace": "default", "policy_ids": [policy_id],
            "package": {"name": "filestream", "version": v},
            "inputs": {"filestream-filestream": {"enabled": True, "streams": {"filestream.filestream": {
                "enabled": True, "vars": {"paths": [f"{log_dir.rstrip('/')}/{file}"], "data_stream.dataset": dataset,
                                          "parsers": PARSERS, "pipeline": "house-jsonl"}}}}}})
        print(f"  {name} added: {log_dir.rstrip('/')}/{file} -> logs-{dataset}-default")


def import_rules(kb):
    boundary = "house" + os.urandom(8).hex()
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"rules.ndjson\"\r\n"
            f"Content-Type: application/x-ndjson\r\n\r\n").encode() + (HERE / "rules.ndjson").read_bytes() + \
           f"\r\n--{boundary}--\r\n".encode()
    _, d = kb("POST", "/api/detection_engine/rules/_import?overwrite=true", raw=body,
              ctype=f"multipart/form-data; boundary={boundary}")
    if d.get("errors"):
        sys.exit(f"rule import errors: {json.dumps(d['errors'])[:400]}")
    print(f"  {d.get('success_count', 0)} rules imported (enabled, every minute)")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--es", required=True, help="Elasticsearch URL")
    ap.add_argument("--kibana", required=True, help="Kibana URL")
    ap.add_argument("--ca", help="CA certificate for a self-signed stack")
    ap.add_argument("--policy", default="house", help="Fleet agent policy to create or add to")
    ap.add_argument("--log-dir", default="/var/log/house", help="where the house host writes its .jsonl logs")
    ap.add_argument("--no-defend", action="store_true", help="logs only, no Elastic Defend")
    ap.add_argument("--key-out", default="elastic-house.key", help="file for the read-only API key")
    ap.add_argument("--new-key", action="store_true", help="make a new read key and invalidate the old ones")
    a = ap.parse_args()

    # A user's password, never an API key: Elasticsearch won't let an API key make the read key.
    user = os.environ.get("ELASTIC_USERNAME", "elastic")
    pw = os.environ.get("ELASTIC_PASSWORD") or getpass.getpass(f"Password for {user}: ")
    auth = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
    ctx = ssl.create_default_context(cafile=a.ca) if a.ca else ssl.create_default_context()
    es, kb = Api(a.es, auth, ctx), Api(a.kibana, auth, ctx, kibana=True)

    print("1. ingest pipeline")
    es("PUT", "/_ingest/pipeline/house-jsonl", PIPELINE)
    print("  house-jsonl ready")
    print("2. Fleet")
    kb("POST", "/api/fleet/setup")
    pid = agent_policy(kb, a.policy)
    have = package_policies(kb, pid)
    if not a.no_defend:
        add_defend(kb, pid, f"house-defend ({a.policy})", have)
    add_logs(kb, pid, a.policy, a.log_dir, have)
    print("3. detection rules")
    import_rules(kb)
    print("4. API key")
    out = Path(a.key_out)
    if a.new_key and out.exists():
        sys.exit(f"  {out} exists: move or delete it, then run --new-key again")
    _, d = es("GET", "/_security/api_key?name=house-elastic&active_only=true")
    old = [k["id"] for k in d.get("api_keys", [])]
    if out.exists():
        print(f"  {out} exists: no new key")
    elif old and not a.new_key:
        print(f"  an active house-elastic key exists already: keeping it (--new-key replaces it)")
    else:
        _, d = es("POST", "/_security/api_key", {"name": "house-elastic", "role_descriptors": KEY_ROLE})
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(f"ELASTIC_API_KEY={d['encoded']}\n")
        print(f"  read-only key written to {out}: add its line to /etc/house/house.env, then delete the file")
        if old:
            es("DELETE", "/_security/api_key", {"ids": old})
            print(f"  {len(old)} old house-elastic key(s) invalidated: update house.env and restart house-mail and house-elastic")

    q = urllib.parse.quote(f'policy_id:"{pid}"')
    _, d = kb("GET", f"/api/fleet/enrollment_api_keys?kuery={q}")
    token = next((k["api_key"] for k in d.get("items", []) if k.get("active")), None)
    _, d = kb("GET", "/api/fleet/fleet_server_hosts")
    host = next((h["host_urls"][0] for h in d.get("items", []) if h.get("is_default")), "https://FLEET-SERVER:8220")
    print("\nDone. On the house host, install Elastic Agent 9.5 or later from elastic.co/downloads/elastic-agent")
    print("(tar.gz for Linux), then from its folder:")
    print(f"  sudo ./elastic-agent install --url={host} --enrollment-token={token or 'TOKEN-FROM-FLEET'}"
          + (" --certificate-authorities=FLEET-CA.crt" if a.ca else ""))


if __name__ == "__main__":
    main()
