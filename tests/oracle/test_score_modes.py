"""Self-test of score_modes.py's gates (negative controls).

Builds a run_modes.sh run directory by hand (no agent): truth for the
http, tls and proto legs, and every sink in the shape the agent writes it,
with each exchange in both views and each planted value detected once per
view, so the clean fixture passes in every mode. Each other case breaks
one claim and must fail with its own message:

  clean_{full,redacted,metrics_only}   passes
  audit_tls_view_lost    the TLS server process's detections are gone (the
                         old gate, capped at 1.0 and counting the proto
                         leg's emails, passed this): fails
  audit_excess           one http Email detected twice: fails
  audit_proto_lost       the Kafka client-id detections are gone: fails
  debug_log_leak         a planted value in a DEBUG line (redacted): fails
  debug_log_leak_mo      the same in metrics_only: fails
  otlp_leak              a planted value in the OTLP spans (redacted): fails
  otlp_missing           no OTLP spans file (redacted): fails
  otlp_no_requests       OTLP spans that carry no request: fails
  otlp_tls_leg_lost      OTLP spans for the http leg only (the legs share
                         request ids, so a distinct-id count passed): fails
  log_events_one_view    --log-events lines from one view only: fails
  log_events_missing     no --log-events lines (redacted): fails
  log_events_leak        a planted value in a --log-events line: fails
  export_view_lost       the http leg exported from one socket only: fails
  tls_one_process        both TLS records from one process: fails
  redis_one_view         Redis AUTH records from one view only: fails
  metrics_scrape_empty   an empty metrics.txt (a failed scrape): fails
  otlp_in_metrics_only   an OTLP file in metrics_only: fails
  full_dump_missing      full mode without the raw dump: fails

Usage: python3 -I test_score_modes.py [SCORER]  (default: score_modes.py
beside this file). Exits non-zero on any failed case.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCORER = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "score_modes.py")
N = 20


def leg_truth(tag):
    out = []
    for i in range(N):
        post = i % 4 == 0
        out.append({"id": f"q{i}", "method": "POST" if post else "GET",
                    "path": f"/x?id=q{i}&contact={tag}q{i}@example.org",
                    "body_pii": [f"{tag}b{i}@example.com", f"123-45-{1000 + i}"] if post else [],
                    "query_pii": [f"{tag}q{i}@example.org"],
                    "header_pii": [f"{tag}h{i}@example.net", f"{tag}c{i}@example.net"],
                    "secrets": [f"hvs.{tag}vault{i}"], "status": 200, "response_size": 1,
                    "conn": 0, "pos": i})
    return out


def build(mode, d):
    """A clean run of MODE in D; returns the truth by leg."""
    truth = {"http": leg_truth(mode + "http"), "tls": leg_truth(mode + "tls")}
    proto = [{"id": i, "secrets": [f"{mode}rpw{i}"],
              "pii": [f"{mode}k{i}@example.com"] + (["771-55-0199"] if i == 0 else []),
              "auth": "AUTH"} for i in range(N)]
    for leg, ts in [*truth.items(), ("proto", proto)]:
        os.makedirs(f"{d}/{leg}")
        with open(f"{d}/{leg}/truth.jsonl", "w") as f:
            f.writelines(json.dumps(t) + "\n" for t in ts)
    export, audit, log = [], [], []
    ports = {"http": "10.99.0.1:18091", "tls": "127.0.0.1:18445"}
    for leg, ts in truth.items():
        for t in ts:
            for view in range(2):
                e = {"protocol": "http1", "path": f"/x?id={t['id']}&contact=<EMAIL>", "method": t["method"]}
                if leg == "tls":
                    e.update(tls_library="open_ssl", pid=100 + view)
                export.append(e)
                log.append(f"2026-11-28T00:00:00Z  INFO panopticon_agent::event_loop: L7Message "
                           f"protocol=http1 path=Some(\"/x?id={t['id']}&contact=<EMAIL>\")")
                emails = len(t["query_pii"]) + len(t["header_pii"]) + (1 if t["body_pii"] else 0)
                audit += [{"category": "Email", "service_addr": ports[leg]}] * emails
                audit += [{"category": "Ssn", "service_addr": ports[leg]}] * (1 if t["body_pii"] else 0)
    for t in proto:
        for view in range(2):
            export.append({"protocol": "redis", "method": "AUTH"})
            export.append({"protocol": "kafka", "method": "ApiVersions"})
            audit.append({"category": "Email", "service_addr": "10.99.0.1:9092"})
            if len(t["pii"]) > 1:
                audit.append({"category": "Ssn", "service_addr": "10.99.0.1:53"})
    log.append("2026-11-28T00:00:00Z DEBUG panopticon_agent::event_loop: Protocol detected cookie=1")

    def w(name, lines):
        with open(f"{d}/{name}", "w") as f:
            f.writelines(l + "\n" for l in lines)
    w("audit.jsonl", [json.dumps(a) for a in audit])
    w("metrics.txt", ["panopticon_events_total 1"])
    w("debug_state.json", ['{"workers": 4}'])
    if mode == "metrics_only":
        w("agent.log", [l for l in log if "L7Message" not in l])
        return
    w("agent.log", log)
    w("agent.jsonl", [json.dumps(e) for e in export])
    w("otlp.bin", [f"\x0a\x10panopticon.path\x12/x?id={t['id']}&contact=<EMAIL>"
                   for ts in truth.values() for t in ts for view in range(2)])
    if mode == "full":
        raw = [v for ts in truth.values() for t in ts
               for k in ("body_pii", "query_pii", "header_pii", "secrets") for v in t[k]]
        raw += [v for t in proto for k in ("secrets", "pii") for v in t[k]]
        w("raw.pncap", raw)
        w("raw.pcap", raw)


def edit(name, fn):
    def apply(d):
        p = f"{d}/{name}"
        lines = open(p).read().splitlines() if os.path.exists(p) else []
        out = fn(lines)
        if out is None:
            os.remove(p)
        else:
            with open(p, "w") as f:
                f.writelines(l + "\n" for l in out)
    return apply


def drop_audit(addr, cat, share):
    def fn(lines):
        out, dropped, n = [], 0, sum(1 for l in lines if json.loads(l) == {"category": cat, "service_addr": addr})
        for l in lines:
            if json.loads(l) == {"category": cat, "service_addr": addr} and dropped < n * share:
                dropped += 1
                continue
            out.append(l)
        return out
    return fn


def redis_half(lines):
    out, seen = [], 0
    for l in lines:
        if json.loads(l).get("method") == "AUTH":
            seen += 1
            if seen % 2:
                continue
        out.append(l)
    return out


def http_one_view(lines):
    out, seen = [], set()
    for l in lines:
        e = json.loads(l)
        if e.get("protocol") == "http1" and not e.get("tls_library"):
            if e["path"] in seen:
                continue
            seen.add(e["path"])
        out.append(l)
    return out


def tls_one_pid(lines):
    out = []
    for l in lines:
        e = json.loads(l)
        if e.get("tls_library"):
            e["pid"] = 100
        out.append(json.dumps(e))
    return out


PLANTED = "redactedhttpq3@example.org"
CASES = [
    ("clean_full", "full", None, None),
    ("clean_redacted", "redacted", None, None),
    ("clean_metrics_only", "metrics_only", None, None),
    ("audit_tls_view_lost", "redacted", edit("audit.jsonl", drop_audit("127.0.0.1:18445", "Email", 0.5)),
     "audit recall tls Email"),
    ("foreign_kafka_ignored", "redacted", edit("audit.jsonl", lambda ls: ls + ['{"category": "Email", "service_addr": "172.17.0.2:9092"}'] * 50), None),
    ("audit_excess", "redacted", edit("audit.jsonl", lambda ls: ls + ['{"category": "Email", "service_addr": "10.99.0.1:18091"}']),
     "audit http Email"),
    ("audit_proto_lost", "metrics_only", edit("audit.jsonl", drop_audit("10.99.0.1:9092", "Email", 1)),
     "audit recall proto Email"),
    ("debug_log_leak", "redacted",
     edit("agent.log", lambda ls: ls + [f"2026-11-28T00:00:00Z DEBUG x: value {PLANTED}"]),
     "planted values in log debug"),
    ("debug_log_leak_mo", "metrics_only",
     edit("agent.log", lambda ls: ls + ["2026-11-28T00:00:00Z DEBUG x: value metrics_onlyhttpq3@example.org"]),
     "planted values in log debug"),
    ("otlp_leak", "redacted", edit("otlp.bin", lambda ls: ls + [f"panopticon.path /x?id=q1&contact={PLANTED}"]),
     "planted values in OTLP spans"),
    ("otlp_missing", "redacted", edit("otlp.bin", lambda ls: None), "OTLP spans (otlp.bin) missing"),
    ("otlp_no_requests", "redacted", edit("otlp.bin", lambda ls: ["panopticon.method GET"]),
     "OTLP spans (otlp.bin) carries 0 request records"),
    ("otlp_tls_leg_lost", "redacted",
     edit("otlp.bin", lambda ls: ls[:len(ls) // 2]), "OTLP spans (otlp.bin) carries 40 request records for 80"),
    ("log_events_one_view", "full",
     edit("agent.log", lambda ls: [l for i, l in enumerate(ls) if "L7Message" not in l or i % 2 == 0]),
     "--log-events lines carries 40 request records for 80"),
    ("log_events_missing", "redacted", edit("agent.log", lambda ls: [l for l in ls if "L7Message" not in l]),
     "--log-events lines missing"),
    ("log_events_leak", "redacted",
     edit("agent.log", lambda ls: ls + [f"2026-11-28T00:00:00Z  INFO x: L7Message path=Some(\"/x?id=q3&contact={PLANTED}\")"]),
     "planted values in --log-events lines"),
    ("export_view_lost", "redacted", edit("agent.jsonl", http_one_view), "export recall http in all 2 views"),
    ("tls_one_process", "full", edit("agent.jsonl", tls_one_pid), "export recall tls in all 2 views"),
    ("redis_one_view", "redacted", edit("agent.jsonl", redis_half), "export recall redis AUTH/HELLO"),
    ("metrics_scrape_empty", "redacted", edit("metrics.txt", lambda ls: []), "/metrics missing or empty"),
    ("otlp_in_metrics_only", "metrics_only", edit("otlp.bin", lambda ls: ["x"]), "OTLP spans (otlp.bin) exists in mode"),
    ("full_dump_missing", "full", edit("raw.pncap", lambda ls: None), "raw dump (raw.pncap) missing"),
]

failed = 0
for name, mode, mutate, want in CASES:
    d = tempfile.mkdtemp()
    try:
        build(mode, d)
        if mutate:
            mutate(d)
        p = subprocess.run([sys.executable, "-I", SCORER, mode, d, "0.99"], capture_output=True, text=True,
                           env={**os.environ, "MODES_PORTS": "http=18091 tls=18445 proto=9092 proto=53",
                                "MODES_HOSTS": "10.99.0.1 127.0.0.1"})
        out = p.stdout + p.stderr
        ok = p.returncode == 0 if want is None else (p.returncode != 0 and want in out)
    finally:
        shutil.rmtree(d)
    failed += not ok
    expect = "pass" if want is None else f"fail with '{want}'"
    print(f"{'ok  ' if ok else 'FAIL'} {name}: expected {expect}, got rc={p.returncode}")
    if not ok:
        print("   ", out.strip().replace("\n", "\n    ")[-1200:])
sys.exit(1 if failed else 0)
