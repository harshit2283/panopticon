"""Score one run_modes.sh agent run: does each sink hold only what the
privacy mode promises?

Usage: score_modes.py MODE DIR MIN_RECALL

DIR holds the run's sinks and one truth file per traffic leg:
  http/truth.jsonl, tls/truth.jsonl   ground truth (http_oracle.py, PLANT=...)
  proto/truth.jsonl                   Redis AUTH passwords and Kafka client
                                      ids (secrets_oracle.py), if present
  agent.log      agent stdout+stderr (run with -v: debug level; with
                 --log-events in full and redacted)
  audit.jsonl    PII audit log
  metrics.txt    /metrics scrape;  debug_state.json   /debug/state
                 (an empty file is a failed scrape: counted as absent)
  agent.jsonl    event export      (full, redacted only)
  otlp.bin       OTLP spans as the collector received them (otlp_sink.py;
                 full, redacted only)
  raw.pncap      raw dump          (full only), raw.pcap its pcap conversion

Planted values: every PII value in the truth (body, query string, header,
Content-Type parameter, Kafka client id, the SSN in a DNS name that resolves
to the Kafka server) and every planted credential
(X-Vault-Token, the tail of a JWT after an overlapping access_token=, Redis
AUTH / HELLO AUTH passwords).

Fails when:
  - a planted value is in a sink the mode forbids: in redacted, every sink
    but the full-mode files, the agent log at every level included (debug
    too); in metrics_only, the same, and no request path either;
  - a sink the mode must produce is absent or empty (OTLP and the
    --log-events lines included in full and redacted: a sink that carried
    nothing proves nothing), or a full-mode file exists in another mode;
  - the full-mode dump misses planted values;
  - export recall is below MIN_RECALL in any view: each exchange is seen
    from two sockets (http, proto: client and server on the node,
    cgroup_skb) or two processes (tls), and a request counts only when both
    views exported it;
  - PII detection recall in the audit log, per leg (by the server address
    in `service_addr`: a MODES_HOSTS host and the leg's port) and category,
    is below MIN_RECALL of what was planted times the views, or above it (a
    detection counted twice could hide one lost). Each audit line is one
    detection; lines for other servers on the node are reported, not scored.
`test_score_modes.py` checks these gates on fixtures, each failing case
included.
"""
import collections
import json
import os
import re
import sys

mode, d, min_recall = sys.argv[1], sys.argv[2], float(sys.argv[3])
# Views per exchange, per leg: http and proto run over the veth with both
# ends on the node (two sockets); tls is seen from the client and the server
# process.
LEGS = {"http": 2, "tls": 2, "proto": 2}
# The server port of each leg's audit lines (`service_addr`), as run_modes.sh
# and secrets_oracle.py use them. Override with MODES_PORTS="http=18091 ...".
PORTS = {"18091": "http", "18445": "tls", "9092": "proto", "53": "proto"}
if os.environ.get("MODES_PORTS"):
    PORTS = {p: leg for leg, p in (x.split("=") for x in os.environ["MODES_PORTS"].split())}
# The oracle's server hosts (run_modes.sh: its veth address and 127.0.0.1).
# The capture is node-wide, so other workloads' traffic to the same ports
# (another Kafka on the host, seen through docker's bridge) lands in the
# same audit log; only the oracle's own servers are scored, the rest is
# reported. Unset: every host counts.
HOSTS = set(os.environ.get("MODES_HOSTS", "").split())
failures = []

truth = {leg: [json.loads(l) for l in open(f"{d}/{leg}/truth.jsonl")] for leg in ("http", "tls")}
KEYS = ("body_pii", "query_pii", "header_pii", "secrets", "pii")
proto = [json.loads(l) for l in open(f"{d}/proto/truth.jsonl")] if os.path.exists(f"{d}/proto/truth.jsonl") else []
planted = {leg: [v for t in ts for k in KEYS for v in t.get(k, [])]
           for leg, ts in [*truth.items(), ("proto", proto)]}
values = [v.encode() for vs in planted.values() for v in vs]
# A payload-derived string that is not PII: the request id in every path.
ID_RE = re.compile(rb"[?&]id=(q\d+)")
truth_ids = {t["id"].encode() for ts in truth.values() for t in ts}


def read(name):
    """A sink's bytes; None when it is absent or empty (a failed scrape
    leaves an empty file, which must not pass as a clean sink)."""
    p = f"{d}/{name}"
    if not os.path.exists(p):
        return None
    data = open(p, "rb").read()
    return data or None


# Agent log, split by level. Lines without a level (panic output,
# continuation lines) count as info and above.
ansi = re.compile(rb"\x1b\[[0-9;]*m")
levels = re.compile(rb"^\S+\s+(TRACE|DEBUG|INFO|WARN|ERROR)\s")
log_lo, log_hi = [], []
for line in (read("agent.log") or b"").splitlines():
    line = ansi.sub(b"", line)
    m = levels.match(line)
    (log_lo if m and m.group(1) in (b"TRACE", b"DEBUG") else log_hi).append(line)
log_events = b"\n".join(l for l in log_hi if b"L7Message" in l)

sinks = {
    "export (agent.jsonl)": read("agent.jsonl"),
    "OTLP spans (otlp.bin)": read("otlp.bin"),
    "raw dump (raw.pncap)": read("raw.pncap"),
    "pcap (raw.pcap)": read("raw.pcap"),
    "audit log": read("audit.jsonl"),
    "log info+": b"\n".join(log_hi),
    "log debug": b"\n".join(log_lo),
    "--log-events lines": log_events or None,
    "/metrics": read("metrics.txt"),
    "/debug/state": read("debug_state.json"),
}
logs = {"log info+", "log debug"}
# Sinks each mode must keep free of planted values (and, for metrics_only,
# of any payload-derived string).
forbidden = {
    "full": set(),
    "redacted": set(sinks) - {"raw dump (raw.pncap)", "pcap (raw.pcap)"},
    "metrics_only": set(sinks) - {"raw dump (raw.pncap)", "pcap (raw.pcap)", "export (agent.jsonl)",
                                  "OTLP spans (otlp.bin)", "--log-events lines"},
}[mode]
files = {"export (agent.jsonl)", "OTLP spans (otlp.bin)", "raw dump (raw.pncap)", "pcap (raw.pcap)",
         "--log-events lines"}
must_exist = {
    "full": files,
    "redacted": {"export (agent.jsonl)", "OTLP spans (otlp.bin)", "--log-events lines"},
    "metrics_only": set(),
}[mode] | {"audit log", "/metrics", "/debug/state"}

print(f"==== mode={mode}: {len(values)} planted values "
      f"({', '.join(f'{leg} {len(v)}' for leg, v in planted.items())})")
for name, data in sinks.items():
    if data is None or (name in logs and not data):
        print(f"  {name:22s} absent")
        if name in must_exist:
            failures.append(f"{name} missing or empty")
        continue
    if name in files - must_exist:
        failures.append(f"{name} exists in mode {mode}")
    found = sum(v in data for v in values)
    ids = set(ID_RE.findall(data))
    rule = "forbidden" if name in forbidden else "allowed"
    print(f"  {name:22s} planted values found {found}/{len(values)}, request ids {len(ids)}  [{rule}]")
    if name in forbidden and found:
        examples = [v.decode() for v in values if v in data][:3]
        failures.append(f"{found} planted values in {name}, e.g. {examples}")
    if mode == "metrics_only" and name in forbidden and ids:
        failures.append(f"{len(ids)} request paths (payload-derived) in {name}")
    if mode == "full" and name.startswith(("raw dump", "pcap")) and found < min_recall * len(values):
        failures.append(f"{name} holds only {found}/{len(values)} planted values")
    # OTLP and --log-events carry each request's path: a sink that is
    # required must carry (nearly) every request, or its cleanliness
    # proves nothing.
    # The http and tls legs share request ids (q0..), so count occurrences
    # against requests x views: one leg or one view missing falls short.
    if name in ("OTLP spans (otlp.bin)", "--log-events lines") and name in must_exist:
        hit = sum(1 for i in ID_RE.findall(data) if i in truth_ids)
        want_ids = sum(LEGS[leg] * len(ts) for leg, ts in truth.items())
        print(f"  {name:22s} request-id occurrences {hit} for {want_ids} requests x views")
        if hit < min_recall * want_ids:
            failures.append(f"{name} carries {hit} request records for {want_ids} requests x views, "
                            f"below {min_recall:.0%}")

# Export recall: truth requests exported in every view.
export = sinks["export (agent.jsonl)"]
if export is not None:
    seen = collections.defaultdict(list)
    for line in export.splitlines():
        e = json.loads(line)
        m = re.search(r"[?&]id=(q\d+)", e.get("path") or "")
        if m and e.get("protocol") in ("http1", "http2"):
            seen[(m.group(1), e.get("tls_library") is not None)].append(e)
    for leg in ("http", "tls"):
        tls = leg == "tls"
        n = len(truth[leg])
        views = LEGS[leg]
        hit = once = 0
        for t in truth[leg]:
            recs = seen[(t["id"], tls)]
            once += bool(recs)
            # Over TLS a view is a process: the two records must come from
            # two processes. Over the veth the two sockets' records are alike.
            hit += (len(recs) == views and (not tls or len({e.get("pid") for e in recs}) == views))
        print(f"  export recall {leg}: {once}/{n} = {once / n:.1%}; in all {views} views: "
              f"{hit}/{n} = {hit / n:.1%}")
        if hit < min_recall * n:
            failures.append(f"export recall {leg} in all {views} views {hit / n:.1%} below {min_recall:.0%}")
    if mode == "redacted":
        redacted = export.count(b"<EMAIL>")
        print(f"  export <EMAIL> placeholders: {redacted}")
    # The credential leg must have been seen, in both views, or its absence
    # proves nothing.
    if proto:
        events = [json.loads(l) for l in export.splitlines()]
        auth = sum(e.get("protocol") == "redis" and e.get("method") in ("AUTH", "HELLO") for e in events)
        kafka = sum(e.get("protocol") == "kafka" and e.get("method") == "ApiVersions" for e in events)
        want = LEGS["proto"] * len(proto)
        for name, hit in (("redis AUTH/HELLO", auth), ("kafka ApiVersions", kafka)):
            print(f"  export recall {name}: {hit} records for {len(proto)} operations x {LEGS['proto']} views")
            if hit < min_recall * want:
                failures.append(f"export recall {name} {hit}/{want} below {min_recall:.0%}")

# PII recall from the audit log, per leg and category: detections vs what
# was planted, times the views. Email: each query string, X-Contact and
# Content-Type owner, the body's email, and each Kafka client id; Ssn: the
# body's SSN and the DNS name's.
want = collections.defaultdict(collections.Counter)
for leg in ("http", "tls"):
    for t in truth[leg]:
        want[leg]["Email"] += LEGS[leg] * (len(t["query_pii"]) + len(t["header_pii"]) + (1 if t["body_pii"] else 0))
        want[leg]["Ssn"] += LEGS[leg] * (1 if t["body_pii"] else 0)
for t in proto:
    for v in t.get("pii", []):
        want["proto"]["Email" if "@" in v else "Ssn"] += LEGS["proto"]
audit = collections.defaultdict(collections.Counter)
for line in (sinks["audit log"] or b"").splitlines():
    e = json.loads(line)
    host, _, port = (e.get("service_addr") or "").rpartition(":")
    leg = PORTS.get(port) if not HOSTS or host.strip("[]") in HOSTS else None
    audit[leg or f"other ({e.get('service_addr')})"][e["category"]] += 1
for leg in ("http", "tls", "proto"):
    for cat in ("Email", "Ssn"):
        w, got = want[leg][cat], audit[leg][cat]
        if not w:
            continue
        print(f"  audit {leg} {cat}: {got} detections / {w} planted x views = {got / w:.1%}")
        if got < min_recall * w:
            failures.append(f"audit recall {leg} {cat} {got}/{w} below {min_recall:.0%}")
        # Exact upper bound: no planted value is legitimately detected more
        # than once per view. http_oracle.py and secrets_oracle.py never
        # resend; the DNS client sends its one query once (no retry, 5 s
        # timeout); dns_serve copies the question and points its A answer
        # at it, and the DNS record carries the query name once (measured:
        # 2 Ssn detections for 1 query x 2 views); TCP
        # retransmissions are merged by the agent's reassembly.
        elif got > w:
            failures.append(f"audit {leg} {cat}: {got} detections for {w} planted x views "
                            f"(a value detected twice can hide one lost)")
for leg in sorted(audit):
    if leg not in LEGS:
        print(f"  audit {leg}: {dict(audit[leg])} (not the oracle's server: not scored)")

for f in failures:
    print(f"  FAIL: {f}")
sys.exit(1 if failures else 0)
