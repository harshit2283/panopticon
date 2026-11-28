"""Capture recall at load: completed request ids (loadgen.go -out) vs the
agent's JSONL export.

A request counts as seen in every view only when exactly VIEWS records carry
its id (--views, default 1): unscoped, cgroup_skb exports each exchange from
the client's socket and from the server's (run_load.sh passes 2), and the
two records are alike, so one view missing leaves every request at one
record. With MIN_RECALL, exits non-zero when recall or per-view recall is
below it, or on any request exported more than VIEWS times.
`test_score_load.py` checks these gates.

Usage: score_load.py IDS AGENT_JSONL [MIN_RECALL] [--views=N]
"""
import collections
import json
import re
import sys

opts = dict(a.split("=", 1) for a in sys.argv[1:] if a.startswith("--") and "=" in a)
argv = [a for a in sys.argv if not a.startswith("--")]
views = int(opts.get("--views", 1))
sent = set(l.strip() for l in open(argv[1]) if l.strip())
ID = re.compile(r"[?&]id=(r\d+)")
seen = collections.Counter()
other = 0
for line in open(argv[2]):
    e = json.loads(line)
    m = ID.search(e.get("path") or "")
    if m and m.group(1) in sent:
        seen[m.group(1)] += 1
    else:
        other += 1
found = len(seen)
whole = sum(1 for c in seen.values() if c == views)
dups = sum(1 for c in seen.values() if c > views)
recall = found / max(len(sent), 1)
per_view = whole / max(len(sent), 1)
print(f"sent={len(sent)} recall={recall:.2%} ({found}) per-view recall={per_view:.2%} "
      f"({whole} seen exactly {views} time(s)) duplicates={dups} unmatched_records={other}")
if len(argv) > 3:
    need = float(argv[3])
    if recall < need:
        sys.exit(f"recall {recall:.2%} below required {need:.2%}")
    if per_view < need:
        sys.exit(f"per-view recall {per_view:.2%} ({views} view(s)) below required {need:.2%}")
    if dups:
        sys.exit(f"{dups} requests exported more than {views} time(s)")
