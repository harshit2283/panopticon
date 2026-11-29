"""Self-test of score_load.py's gates (negative controls): every request in
both views passes; one view missing for every request (union recall still
100%) fails on per-view recall; a request exported three times (a Go client
replay) passes and is reported; one view, VIEWS 1, passes.

Usage: python3 -I test_score_load.py [SCORER]
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCORER = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "score_load.py")
IDS = [f"r{i}" for i in range(200)]


def run(records, *args):
    d = tempfile.mkdtemp()
    with open(f"{d}/ids.txt", "w") as f:
        f.writelines(i + "\n" for i in IDS)
    with open(f"{d}/agent.jsonl", "w") as f:
        f.writelines(json.dumps({"protocol": "http1", "path": f"/x?id={r}"}) + "\n" for r in records)
    p = subprocess.run([sys.executable, "-I", SCORER, f"{d}/ids.txt", f"{d}/agent.jsonl", *args],
                       capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


CASES = [
    ("both_views", IDS * 2, ("0.99", "--views=2"), None),
    ("one_view_lost", IDS, ("0.99", "--views=2"), "per-view recall"),
    ("replayed_ok", IDS * 2 + IDS[:1], ("0.99", "--views=2"), None),
    ("single_view", IDS, ("0.99",), None),
]
failed = 0
for name, recs, args, want in CASES:
    rc, out = run(recs, *args)
    ok = rc == 0 if want is None else (rc != 0 and want in out)
    failed += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {name}: rc={rc}")
    if not ok:
        print("   ", out.strip())
sys.exit(1 if failed else 0)
