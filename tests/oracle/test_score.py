"""Self-test of score.py's gates (negative controls).

Runs the scorer as a subprocess on small hand-built truth / export fixtures
(no agent) in the shape run.sh produces with cgroup_skb: every exchange
exported once from the client's socket and once from the server's, the two
records alike. Each case states the scorer's expected outcome; a failing
case must fail with its own message (not, say, a KeyError):

  both_views        every request in both views, fields right: passes
  server_view_lost  one view missing for every request (recall over the
                    union is still 100%): per-view recall fails
  one_view_partly   one view missing for 5% of requests: per-view recall fails
  duplicate         one request exported three times: duplicates fail
  status_wrong      one view exports status 0 for 5% of requests (the first
                    record right): status accuracy fails
  size_wrong        response size wrong in one view for 5%: fails
  method_wrong      method wrong in one view for 5%: fails
  body_missing      POST bodies dropped from one view: fails
  body_unredacted   a complete POST body whose PII is masked by nothing
                    (no placeholder, no raw value): fails
  pii_leak          a raw planted value in the export: fails
  one_view_ok       VIEWS 1 (a per-process TLS view), each request once:
                    passes
  min_records       --withheld --min-records with 10% of the records: fails

Usage: python3 -I test_score.py [SCORER]   (default: score.py beside this
file). Exits non-zero on any failed case.
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCORER = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "score.py")
N = 100


def truth():
    out = []
    for i in range(N):
        post = i % 4 == 0
        out.append({
            "id": f"q{i}", "method": "POST" if post else "GET",
            "path": f"/submit?id=q{i}" if post else f"/len/10?id=q{i}",
            "body_pii": [f"u{i}@example.com", f"123-45-{1000 + i}"] if post else [],
            "query_pii": [], "header_pii": [], "secrets": [],
            "status": 201 if post else 200, "response_size": 11 if post else 10,
            "conn": i // 10, "pos": i % 10})
    return out


def record(t):
    e = {"protocol": "http1", "direction": "ingress", "timestamp_ns": 1,
         "method": t["method"], "path": t["path"], "status": t["status"],
         "request_size_bytes": 80, "response_size_bytes": t["response_size"],
         "src_addr": 1, "dst_addr": 2, "src_port": 18090, "dst_port": 5000}
    if t["method"] == "POST":
        e["request_body"] = '{"email": "<EMAIL>", "ssn": "<SSN>", "note": "pp"}'
    return e


def export(ts, views=2, mutate=None):
    """Every truth request `views` times; mutate(i, view, record) may edit a
    record in place or return None to drop it, or a list to emit several."""
    out = []
    for i, t in enumerate(ts):
        for v in range(views):
            e = record(t)
            r = mutate(i, v, e) if mutate else e
            if r is None:
                continue
            out.extend(r if isinstance(r, list) else [r])
    return out


def run(ts, recs, *args):
    d = tempfile.mkdtemp()
    with open(f"{d}/truth.jsonl", "w") as f:
        f.writelines(json.dumps(t) + "\n" for t in ts)
    with open(f"{d}/agent.jsonl", "w") as f:
        f.writelines(json.dumps(e) + "\n" for e in recs)
    p = subprocess.run([sys.executable, "-I", SCORER, f"{d}/truth.jsonl", f"{d}/agent.jsonl", *args],
                       capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def set_(field, value):
    def m(i, v, e):
        if v == 1 and i % 20 == 0:
            e[field] = value
        return e
    return m


ts = truth()
CASES = [
    ("both_views", export(ts), ("0.99", "--views=2"), None),
    ("server_view_lost", export(ts, mutate=lambda i, v, e: e if v == 0 else None),
     ("0.99", "--views=2"), "per-view recall"),
    ("one_view_partly", export(ts, mutate=lambda i, v, e: None if v == 1 and i % 20 == 0 else e),
     ("0.99", "--views=2"), "per-view recall"),
    ("duplicate", export(ts, mutate=lambda i, v, e: [e, dict(e)] if i == 3 and v == 0 else e),
     ("0.99", "--views=2"), "exported more than 2 time(s)"),
    ("status_wrong", export(ts, mutate=set_("status", 0)), ("0.99", "--views=2"), "status accuracy"),
    ("size_wrong", export(ts, mutate=set_("response_size_bytes", 7)), ("0.99", "--views=2"),
     "response_size accuracy"),
    ("method_wrong", export(ts, mutate=set_("method", "PUT")), ("0.99", "--views=2"), "method accuracy"),
    ("body_missing", export(ts, mutate=lambda i, v, e: (e.pop("request_body", None), e)[1] if v == 1 else e),
     ("0.99", "--views=2"), "request body in"),
    ("body_unredacted", export(ts, mutate=lambda i, v, e: (
        e.update(request_body='{"email": "", "ssn": "", "note": "pp"}') if "request_body" in e and i == 0 else None, e)[1]),
     ("0.99", "--views=2"), "carry no <EMAIL>/<SSN> placeholder"),
    ("pii_leak", export(ts, mutate=lambda i, v, e: (
        e.update(request_body='{"email": "u0@example.com", "ssn": "<SSN>"}') if i == 0 else None, e)[1]),
     ("0.99", "--views=2"), "raw PII values reached the export"),
    ("one_view_ok", export(ts, views=1), ("0.99",), None),
]
# --withheld: no record may carry a path; the bar is the record count.
withheld = [{k: v for k, v in record(t).items() if k not in ("path", "status", "request_body")}
            for t in ts]
CASES.append(("withheld_ok", withheld, ("0", "--withheld", "--min-records=0.99"), None))
CASES.append(("min_records", withheld[:10], ("0", "--withheld", "--min-records=0.99"), "below 99.0%"))

failed = 0
for name, recs, args, want in CASES:
    rc, out = run(ts, recs, *args)
    ok = rc == 0 if want is None else (rc != 0 and want in out)
    failed += not ok
    expect = "pass" if want is None else f"fail with '{want}'"
    print(f"{'ok  ' if ok else 'FAIL'} {name}: expected {expect}, got rc={rc}")
    if not ok:
        print("   ", out.strip().replace("\n", "\n    ")[-800:])
sys.exit(1 if failed else 0)
