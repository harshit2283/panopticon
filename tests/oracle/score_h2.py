"""Score the agent's JSONL export against grpc_oracle.py truth (gRPC over
h2c; the scorer also takes HTTP/2 truth with a `status` field, but no
oracle writes one yet: plain HTTP/2 has no ground-truth oracle).

Per truth call (matched by its `tok_<id>_` token anywhere in the agent
record: path, headers, request or response body): recall, duplicates, path
accuracy, status accuracy (grpc-status for gRPC, :status for HTTP/2) over
every matching record (each view), PII visibility (calls that sent PII
whose records carry a PII finding, among the calls found) and raw PII
leaks.

VIEWS (default 1) is how many sockets of each call the agent sees: 2 when
client and server both run on the node (run_protocols.sh). A record carries
no socket identity, so a call counts as seen in every view only when exactly
VIEWS records of the right protocol and path match it; with MIN_RECALL, that
per-view recall must reach it too, so one socket's view failing (the other
still matching) fails the run. With MIN_RECALL, status accuracy and PII
visibility must reach it too. `test_score_fields.py` checks these gates.

Usage: score_h2.py TRUTH AGENT_JSONL [MIN_RECALL [VIEWS]]
"""
import collections
import json
import re
import sys

truth = {}
for line in open(sys.argv[1]):
    t = json.loads(line)
    truth[t["id"]] = t
proto = next(iter(truth.values()))["proto"]
TOKEN = re.compile(r"tok_\d+_")

seen = collections.defaultdict(list)
protocols = collections.Counter()
for line in open(sys.argv[2]):
    e = json.loads(line)
    protocols[e.get("protocol")] += 1
    if e.get("protocol") not in ("grpc", "http2"):
        continue
    text = json.dumps([e.get("path"), e.get("headers"), e.get("request_body"), e.get("payload_text")])
    for tok in set(TOKEN.findall(text)):
        if tok in truth:
            seen[tok].append(e)

n = len(truth)
found = [k for k in truth if seen[k]]
dups = [k for k in found if len(seen[k]) > 1]
path_ok = [k for k in found if all(e.get("path") == truth[k]["path"] for e in seen[k])]
expected_status = "grpc_status" if proto == "grpc" else "status"
status_ok = [k for k in found if all(e.get("status") == truth[k][expected_status] for e in seen[k])]
print(f"{proto}: truth={n} recall={len(found)/n:.1%} ({len(found)}/{n}) duplicates={len(dups)}"
      f"  (agent protocols: {dict(protocols)})")
print(f"  path accuracy={len(path_ok)/max(len(found),1):.1%}  "
      f"status accuracy={len(status_ok)/max(len(found),1):.1%}")
views = int(sys.argv[4]) if len(sys.argv) > 4 else 1
whole = [k for k in truth
         if sum(e.get("protocol") == proto and e.get("path") == truth[k]["path"]
                for e in seen[k]) == views
         and len(seen[k]) == views]
print(f"  calls seen in all {views} view(s) with protocol {proto} and the path: "
      f"{len(whole)}/{n} ({len(whole)/n:.1%})")
bad = collections.Counter((truth[k][expected_status], tuple(e.get("status") for e in seen[k]))
                          for k in found if k not in status_ok)
if bad:
    print("  status mismatches (truth, agent):", dict(bad.most_common(5)))
by_path = collections.defaultdict(lambda: [0, 0])
for k, t in truth.items():
    by_path[t["path"]][1] += 1
    by_path[t["path"]][0] += bool(seen[k])
print("  recall by path:", {p: f"{a}/{b}" for p, (a, b) in sorted(by_path.items())})

with_pii = [k for k in found if truth[k]["pii"]]
pii_seen = [k for k in with_pii if all((e.get("pii") or {}).get("entities") for e in seen[k])]
export_text = open(sys.argv[2]).read()
leaks = [v for k in truth for v in truth[k]["pii"] if v in export_text]
print(f"  PII visibility: flagged (in every record) in {len(pii_seen)}/{len(with_pii)} calls found that sent PII; "
      f"raw PII values in export: {len(leaks)}")

if len(sys.argv) > 3 and leaks:
    sys.exit(f"{len(leaks)} raw PII values reached the export")
if len(sys.argv) > 3 and len(found) / n < float(sys.argv[3]):
    sys.exit(f"recall {len(found)/n:.1%} below required {float(sys.argv[3]):.1%}")
if len(sys.argv) > 3 and len(whole) / n < float(sys.argv[3]):
    sys.exit(f"per-view recall {len(whole)/n:.1%} ({views} view(s)) below required "
             f"{float(sys.argv[3]):.1%}")
if len(sys.argv) > 3 and found and len(status_ok) / len(found) < float(sys.argv[3]):
    sys.exit(f"status accuracy {len(status_ok)/len(found):.1%} below required {float(sys.argv[3]):.1%}")
if len(sys.argv) > 3 and with_pii and len(pii_seen) / len(with_pii) < float(sys.argv[3]):
    sys.exit(f"PII visibility {len(pii_seen)}/{len(with_pii)} below required {float(sys.argv[3]):.1%}")
