"""Self-test of score_k8s.py (negative controls): IPv4 attributed on both
nodes, IPv6 absent, passes (IPv6 reported KNOWN-NOT-CAPTURED); one node's
export missing its records fails; a record naming the wrong workload fails;
a record with no workload names fails; an IPv6 record in an export fails
("IPv6 is now captured"); a truth with no IPv4 request fails; a truncated
final export line passes (reported), a broken line before the end fails.

Usage: python3 -I test_score_k8s.py [SCORER]
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCORER = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "score_k8s.py")
N = 50
TRUTH = [{"id": f"{tag}-{i}", "family": fam, "path": f"/k8s?id={tag}-{i}", "status": 200}
         for fam, tag in (("ipv4", "v4"), ("ipv6", "v6"), ("v4mapped", "m4")) for i in range(N)]


def rec(t, src="k8sora/server", dst="k8sora/client"):
    e = {"protocol": "http1", "path": t["path"], "status": 200}
    if src:
        e["src_workload"] = src
    if dst:
        e["dst_workload"] = dst
    return e


def run(truth, a, b):
    d = tempfile.mkdtemp()
    with open(f"{d}/truth.log", "w") as f:
        f.writelines("TRUTH " + json.dumps(t) + "\n" for t in truth)
    for name, recs in (("a", a), ("b", b)):
        with open(f"{d}/{name}.jsonl", "w") as f:
            f.writelines((e if isinstance(e, str) else json.dumps(e)) + "\n" for e in recs)
    p = subprocess.run([sys.executable, "-I", SCORER, f"{d}/truth.log", "0.99", "k8sora",
                        f"node-a={d}/a.jsonl", f"node-b={d}/b.jsonl"], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


v4 = [rec(t) for t in TRUTH if t["family"] == "ipv4"]
CASES = [
    ("clean", TRUTH, v4, v4, None),
    ("node_b_missing", TRUTH, v4, [], "node-b: IPv4 attributed 0/50"),
    ("wrong_workload", TRUTH, v4, [rec(t, dst="k8sora/other") for t in TRUTH if t["family"] == "ipv4"],
     "node-b: IPv4 attributed 0/50"),
    ("no_names", TRUTH, v4, [rec(t, src=None, dst=None) for t in TRUTH if t["family"] == "ipv4"],
     "node-b: IPv4 attributed 0/50"),
    ("ipv6_captured", TRUTH, v4 + [rec(TRUTH[N])], v4, "IPv6 is now captured"),
    ("truncated_last_line", TRUTH, v4 + ['{"protocol": "http1", "pa'], v4, None),
    ("broken_middle_line", TRUTH, v4[:10] + ['{"protocol"'] + v4[10:], v4, "is not JSON"),
    ("no_ipv4_truth", [t for t in TRUTH if t["family"] != "ipv4"], [], [], "no IPv4 request"),
]
failed = 0
for name, truth, a, b, want in CASES:
    rc, out = run(truth, a, b)
    ok = (rc == 0 and "KNOWN-NOT-CAPTURED" in out) if want is None else (rc != 0 and want in out)
    failed += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {name}: rc={rc}")
    if not ok:
        print("   ", out.strip().replace("\n", "\n    "))
sys.exit(1 if failed else 0)
