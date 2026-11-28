"""Score tests/k8s/run_kind.sh: pod attribution across nodes, by address
family.

Inputs: the client Job's truth (its log's `TRUTH {...}` lines, one per
completed request: id, family, path) and each node agent's JSON export.
The server and client pods run on different workers, so each request
crosses nodes, and the agent on each of the two nodes sees its own pod's
socket of it (one view per node).

Gates (MIN_RECALL):
  ipv4      on each of the two nodes, at least MIN_RECALL of the IPv4
            requests are exported as HTTP/1.1 with their path and status,
            and every such record names both ends by workload:
            {src_workload, dst_workload} == {NS/server, NS/client}
  ipv6      known not captured (the capture programs drop IPv6): an IPv6
            request in any export fails the run with "IPv6 is now
            captured", so the expectation is updated rather than silently
            passing; zero is reported as KNOWN-NOT-CAPTURED
  v4mapped  IPv4 to an AF_INET6 listener (v4-mapped addresses): reported
            only (not gated); its expectation is not settled
A truncated final export line is tolerated and reported; any other line
that is not JSON fails. `test_score_k8s.py` checks these gates.

Usage: score_k8s.py TRUTH MIN_RECALL NS NODE=EXPORT NODE=EXPORT
"""
import collections
import json
import re
import sys

truth_path, min_recall, ns = sys.argv[1], float(sys.argv[2]), sys.argv[3]
nodes = dict(a.split("=", 1) for a in sys.argv[4:])
truth = {}
for line in open(truth_path):
    m = re.search(r"TRUTH (\{.*\})", line)
    if m:
        t = json.loads(m.group(1))
        truth[t["id"]] = t
fam = collections.Counter(t["family"] for t in truth.values())
print(f"truth: {dict(fam)} requests")
failures = []
if not fam.get("ipv4"):
    failures.append("no IPv4 request in the truth (the client did not run)")
want_pair = {f"{ns}/server", f"{ns}/client"}
ID = re.compile(r"[?&]id=((?:v4|v6|m4)-\d+)")
for node, path in nodes.items():
    seen = collections.defaultdict(list)
    try:
        lines = open(path).read().splitlines()
    except OSError as e:
        failures.append(f"{node}: no export ({e})")
        continue
    for i, line in enumerate(lines):
        try:
            e = json.loads(line)
        except ValueError:
            # Only a cut final line (an export stopped mid-write) is
            # tolerated, and counted; anything else is a broken export.
            if i == len(lines) - 1:
                print(f"  {node}: final line truncated (ignored)")
                continue
            failures.append(f"{node}: line {i + 1} of {len(lines)} is not JSON")
            break
        m = ID.search(e.get("path") or "")
        if m and m.group(1) in truth and e.get("protocol") == "http1":
            seen[m.group(1)].append(e)
    by = collections.defaultdict(lambda: [0, 0, 0])  # family -> found, named right, total
    wrong = collections.Counter()
    for k, t in truth.items():
        f = by[t["family"]]
        f[2] += 1
        if seen[k]:
            f[0] += 1
            ok = all({e.get("src_workload"), e.get("dst_workload")} == want_pair
                     and e.get("status") == t["status"] for e in seen[k])
            f[1] += ok
            if not ok:
                e = seen[k][0]
                wrong[(e.get("src_workload"), e.get("dst_workload"), e.get("status"))] += 1
    for family in ("ipv4", "ipv6", "v4mapped"):
        found, named, total = by[family]
        if not total:
            continue
        print(f"  {node} {family}: exported {found}/{total}, both ends named {ns}/server and "
              f"{ns}/client with the right status: {named}/{total}")
    if wrong:
        print(f"  {node} wrong attribution (src_workload, dst_workload, status):", dict(wrong.most_common(4)))
    found, named, total = by["ipv4"]
    if total and named < min_recall * total:
        failures.append(f"{node}: IPv4 attributed {named}/{total}, below {min_recall:.0%}")
    found6, _, total6 = by["ipv6"]
    if found6:
        failures.append(f"{node}: IPv6 is now captured ({found6}/{total6} requests exported): "
                        f"update the expectation in score_k8s.py and the docs (IPv6 not captured)")
    elif total6:
        print(f"  {node} ipv6: KNOWN-NOT-CAPTURED (0/{total6} exported, as documented)")
        print(f"::warning title=IPv6 not captured::{node}: 0/{total6} IPv6 requests exported "
              f"(known gap: the capture programs drop IPv6)")
for f in failures:
    print(f"FAIL: {f}")
sys.exit(1 if failures else 0)
