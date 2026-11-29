"""Self-test of score_scope.py's `tuples:TAG` gate (negative controls).

Builds a run_scope.sh scenario directory by hand (no agent): expect.json
with one tag's four views and raw.jsonl with that tag's raw-dump events,
two connections, both ends on the node. E in an expected tuple is
positional: any port in that position is the client's (possibly NAT
remapped), a number anywhere else must match. Cases:

  clean                  ephemeral client ports: passes
  remapped_to_fixed      NAT remapped one client's port to 8080, the
                         server's port (MASQUERADE --random-fully can draw
                         any port; the old gate, keeping every port the
                         expectation names, failed this): passes
  wrong_fixed_port       the server's port is 8081 in one view: fails
  ports_swapped          one client Egress event with its ports swapped
                         (8080 in the client's position, the client's port
                         in the server's): fails
  view_missing           no server Ingress events: fails
  extra_view             the tag's marker in a view the expectation lacks
                         (a client address not in client_ip): fails

Usage: python3 -I test_score_scope.py [SCORER]  (default: score_scope.py
beside this file). Exits non-zero on any failed case.
"""
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCORER = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "score_scope.py")

CLI, SRV, PORT = "10.42.0.1", "10.42.0.13", 8080
EXPECT = {"NP": {
    "client Egress": "%s:E>%s:%d" % (CLI, SRV, PORT),
    "client Ingress": "%s:%d>%s:E" % (SRV, PORT, CLI),
    "server Egress": "%s:%d>%s:E" % (SRV, PORT, CLI),
    "server Ingress": "%s:E>%s:%d" % (CLI, SRV, PORT),
    "client_ip": CLI,
}}


def ev(direction, src, sport, dst, dport, n):
    return {"direction": direction, "src": src, "src_port": sport, "dst": dst, "dst_port": dport,
            "payload_b64": base64.b64encode(b"POST /B2M-NP-%d HTTP/1.1\r\n\r\n" % n).decode()}


def conn(cport, n, sport=PORT, cli=CLI):
    """One connection's four views: client and server, each direction."""
    return [ev("Egress", cli, cport, SRV, sport, n), ev("Ingress", SRV, sport, cli, cport, n),
            ev("Egress", SRV, sport, cli, cport, n), ev("Ingress", cli, cport, SRV, sport, n)]


def clean():
    return conn(41000, 0) + conn(41002, 1)


def remapped_to_fixed():
    return conn(41000, 0) + conn(PORT, 1)


def wrong_fixed_port():
    evs = clean()
    evs[3] = ev("Ingress", CLI, 41000, SRV, 8081, 0)
    return evs


def ports_swapped():
    evs = clean()
    evs[0] = ev("Egress", CLI, PORT, SRV, 41000, 0)
    return evs


def view_missing():
    return [e for e in clean() if not (e["direction"] == "Ingress" and e["dst"] == SRV)]


def extra_view():
    return clean() + conn(41004, 2, cli="10.42.0.99")[:1]


CASES = [("clean", clean, True), ("remapped_to_fixed", remapped_to_fixed, True),
         ("wrong_fixed_port", wrong_fixed_port, False), ("ports_swapped", ports_swapped, False),
         ("view_missing", view_missing, False), ("extra_view", extra_view, False)]


def main():
    bad = 0
    for name, build, want_pass in CASES:
        d = tempfile.mkdtemp(prefix="score_scope_")
        try:
            with open(os.path.join(d, "expect.json"), "w") as f:
                json.dump(EXPECT, f)
            with open(os.path.join(d, "raw.jsonl"), "w") as f:
                for e in build():
                    f.write(json.dumps(e) + "\n")
            r = subprocess.run([sys.executable, "-I", SCORER, d, "tuples:NP"],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
            ok = (r.returncode == 0) == want_pass
            bad += not ok
            print("%s %s: scorer %s (want %s)" % ("ok  " if ok else "FAIL", name,
                                                  "passed" if r.returncode == 0 else "failed",
                                                  "pass" if want_pass else "fail"))
            if not ok:
                print(r.stdout)
        finally:
            shutil.rmtree(d)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
