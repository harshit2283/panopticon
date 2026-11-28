"""Self-test of the field-accuracy gates of score_db.py, score_h2.py and
score_mq.py (negative controls).

Each case builds a small truth / export fixture (no agent, two views per
operation, as run_protocols.sh and run_messaging.sh see them) and runs the
scorer as a subprocess at MIN_RECALL 0.99. The clean fixture of each scorer
passes; every other case breaks one claim the README states and must fail
with its own message:

  db_clean / h2_clean / mq_*_clean      pass
  db_error_flag      a failed statement exported with status 0 in one view
  db_pii_unflagged   a PII-carrying statement's records carry no PII finding
  h2_status_zero     grpc-status 0 exported for every failing call (Fail)
  h2_status_one_view the right grpc-status in one view, 0 in the other
  h2_pii_unflagged   the PII calls' records carry no PII finding
  mq_return_lost     every AMQP Basic.Return lost (overall recall stays
                     above 99%, which the old gate checked)
  mq_topic_wrong     the Kafka topic (path) wrong in one view
  mq_error_wrong     the Kafka error code exported as 0 in one view
  mq_dns_answers     DNS answers dropped from every record
  mq_dns_qtype       DNS query type wrong in one view
  mq_dns_rcode       DNS rcode exported as 0 (NOERROR) for NXDOMAIN
  mq_ack_one_view    client Basic.Ack records from one view only
  mq_pii_unflagged   a published message with PII carries no PII finding

Usage: python3 -I test_score_fields.py [SCORER_DIR]  (default: this file's
directory). Exits non-zero on any failed case.
"""
import copy
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DIR = sys.argv[1] if len(sys.argv) > 1 else HERE
PII = {"pii": {"entities": [{"category": "Email"}]}}


def run(scorer, truth, recs, *extra):
    d = tempfile.mkdtemp()
    with open(f"{d}/t.jsonl", "w") as f:
        f.writelines(json.dumps(t) + "\n" for t in truth)
    with open(f"{d}/a.jsonl", "w") as f:
        f.writelines(json.dumps(e) + "\n" for e in recs)
    p = subprocess.run([sys.executable, "-I", os.path.join(DIR, scorer), f"{d}/t.jsonl", f"{d}/a.jsonl",
                        *extra], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


# ── score_db.py: 100 Redis operations, every 10th an error, every 5th with PII
db_truth = [{"id": f"tok_{i}_", "proto": "redis", "verb": "GET" if i % 2 else "SET",
             "error": i % 10 == 0, "pii": [f"u{i}@example.com"] if i % 5 == 0 else [], "via": ""}
            for i in range(100)]


def db_export(mutate=None):
    out = []
    for i, t in enumerate(db_truth):
        for v in range(2):
            e = {"protocol": "redis", "method": t["verb"], "path": t["id"] + "key",
                 "status": 1 if t["error"] else 0}
            if t["pii"]:
                e.update(copy.deepcopy(PII))
            out.append(mutate(i, v, e) if mutate else e)
    return out


# ── score_h2.py: 100 gRPC calls, every 4th a Fail (grpc-status 5), every 3rd with PII
h2_truth = [{"id": f"tok_{i}_", "proto": "grpc",
             "path": "/oracle.Svc/Fail" if i % 4 == 0 else "/oracle.Svc/Echo",
             "grpc_status": 5 if i % 4 == 0 else 0,
             "pii": [f"g{i}@example.com"] if i % 4 and i % 3 == 0 else []} for i in range(100)]


def h2_export(mutate=None):
    out = []
    for i, t in enumerate(h2_truth):
        for v in range(2):
            e = {"protocol": "grpc", "path": t["path"], "status": t["grpc_status"],
                 "request_body": json.dumps({"id": t["id"], "email": "<EMAIL>"})}
            if t["pii"]:
                e.update(copy.deepcopy(PII))
            out.append(mutate(i, v, e) if mutate else e)
    return out


# ── score_mq.py
def mq(proto, kinds):
    truth, export = [], []
    n = 0
    for kind, verb, count, extra in kinds:
        for _ in range(count):
            tok = f"tok_{n}_"
            n += 1
            t = {"id": tok, "proto": proto, "kind": kind, "verb": verb, "path": extra.get("path", "q1"),
                 "status": extra.get("status", 0), "tokens": [tok], "pii": extra.get("pii", []), "via": ""}
            if proto == "dns":
                t.update(qtype=1, answers=["10.0.0.%d" % (n % 250)], path=f"{tok}.oracle.test")
            truth.append(t)
            for _ in range(2):
                e = {"protocol": proto, "method": verb, "path": t["path"], "status": t["status"],
                     "payload_text": f"{tok} body", "direction": "egress"}
                if proto == "dns":
                    e.update(headers=[["qtype", 1]], payload_text=f"{tok} <IP_V4>")
                if t["pii"]:
                    e.update(copy.deepcopy(PII))
                export.append(e)
    return truth, export


AMQP = [("publish", "Basic.Publish", 200, {"pii": ["m@example.com"]}), ("deliver", "Basic.Deliver", 150, {}),
        ("get", "Basic.GetOk", 100, {}), ("return", "Basic.Return", 3, {"status": 312})]
KAFKA = [("produce", "Produce", 100, {"path": "o.topic"}),
         ("produce", "Produce", 20, {"path": "o.bad", "status": 3})]
DNS = [("query", "QUERY", 90, {}), ("query", "QUERY", 10, {"status": 3})]


def mutate_mq(records, pred, fn):
    out, seen = [], set()
    for e in records:
        key = json.dumps(e, sort_keys=True)
        first = key not in seen
        seen.add(key)
        if pred(e):
            r = fn(copy.deepcopy(e), first)
            if r is None:
                continue
            out.append(r)
        else:
            out.append(e)
    return out


def second_view(change):
    """Apply `change` to the second copy of each matching record."""
    def fn(e, first):
        return e if first else change(e)
    return fn


amqp_t, amqp_e = mq("amqp", AMQP)
acks = 50
amqp_t.append({"id": "acks", "proto": "amqp", "kind": "count", "verb": "Basic.Ack", "count": acks,
               "tokens": [], "pii": []})
amqp_e += [{"protocol": "amqp", "method": "Basic.Ack", "direction": "egress"}] * (2 * acks)
kafka_t, kafka_e = mq("kafka", KAFKA)
dns_t, dns_e = mq("dns", DNS)


def setf(field, value):
    def f(e):
        e[field] = value
        return e
    return f


MQ = ("--views", "2")
CASES = [
    ("db_clean", "score_db.py", db_truth, db_export(), ("0.99", "2"), None),
    ("db_error_flag", "score_db.py", db_truth,
     db_export(lambda i, v, e: dict(e, status=0) if db_truth[i]["error"] and v == 1 else e),
     ("0.99", "2"), "error-flag accuracy"),
    ("db_pii_unflagged", "score_db.py", db_truth,
     db_export(lambda i, v, e: {k: x for k, x in e.items() if k != "pii"} if i % 10 == 5 else e),
     ("0.99", "2"), "PII visibility"),
    ("h2_clean", "score_h2.py", h2_truth, h2_export(), ("0.99", "2"), None),
    ("h2_status_zero", "score_h2.py", h2_truth,
     h2_export(lambda i, v, e: dict(e, status=0)), ("0.99", "2"), "status accuracy"),
    ("h2_status_one_view", "score_h2.py", h2_truth,
     h2_export(lambda i, v, e: dict(e, status=0) if v == 1 else e), ("0.99", "2"), "status accuracy"),
    ("h2_pii_unflagged", "score_h2.py", h2_truth,
     h2_export(lambda i, v, e: {k: x for k, x in e.items() if k != "pii"}), ("0.99", "2"), "PII visibility"),
    ("mq_amqp_clean", "score_mq.py", amqp_t, amqp_e, ("0.99", *MQ), None),
    ("mq_kafka_clean", "score_mq.py", kafka_t, kafka_e, ("0.99", *MQ), None),
    ("mq_dns_clean", "score_mq.py", dns_t, dns_e, ("0.99", *MQ), None),
    ("mq_return_lost", "score_mq.py", amqp_t,
     [e for e in amqp_e if e.get("method") != "Basic.Return"], ("0.99", *MQ), "return recall 0/3"),
    ("mq_topic_wrong", "score_mq.py", kafka_t,
     mutate_mq(kafka_e, lambda e: e["path"] == "o.topic",
               second_view(setf("path", "o.other"))), ("0.99", *MQ), "produce path accuracy"),
    ("mq_error_wrong", "score_mq.py", kafka_t,
     mutate_mq(kafka_e, lambda e: e["status"] == 3, second_view(setf("status", 0))), ("0.99", *MQ),
     "produce status accuracy"),
    ("mq_dns_answers", "score_mq.py", dns_t,
     mutate_mq(dns_e, lambda e: True, lambda e, first: setf("payload_text", e["payload_text"].split()[0])(e)),
     ("0.99", *MQ), "dns answers accuracy"),
    ("mq_dns_qtype", "score_mq.py", dns_t,
     mutate_mq(dns_e, lambda e: True, second_view(setf("headers", [["qtype", 28]]))), ("0.99", *MQ),
     "dns query type accuracy"),
    ("mq_dns_rcode", "score_mq.py", dns_t,
     mutate_mq(dns_e, lambda e: e["status"] == 3, lambda e, first: setf("status", 0)(e)), ("0.99", *MQ),
     "query status accuracy"),
    ("mq_ack_one_view", "score_mq.py", amqp_t,
     [e for e in amqp_e if e.get("method") != "Basic.Ack"] + amqp_e[-acks:], ("0.99", *MQ),
     "Basic.Ack records 50 for 50 sent x 2"),
    ("mq_pii_unflagged", "score_mq.py", amqp_t,
     mutate_mq(amqp_e, lambda e: e.get("method") == "Basic.Publish" and e["payload_text"] < "tok_2",
               lambda e, first: {k: x for k, x in e.items() if k != "pii"}), ("0.99", *MQ),
     "publish PII visibility"),
]

failed = 0
for name, scorer, truth, recs, args, want in CASES:
    rc, out = run(scorer, truth, recs, *args)
    ok = rc == 0 if want is None else (rc != 0 and want in out)
    failed += not ok
    expect = "pass" if want is None else f"fail with '{want}'"
    print(f"{'ok  ' if ok else 'FAIL'} {name}: expected {expect}, got rc={rc}")
    if not ok:
        print("   ", out.strip().replace("\n", "\n    ")[-1000:])
sys.exit(1 if failed else 0)
