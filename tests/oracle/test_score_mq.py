"""Self-test of score_mq.py's Kafka "past body cap" exclusion.

Runs the scorer as a subprocess on small hand-built truth / export /
metrics / agent-config fixtures (no broker, no agent) and checks how it
classifies a consumed record no Fetch record carries:

  unproven  A cut response R shows one record c (partition 0, offset 10)
            whole and stops at the cut; the next record t (offset 11) is
            shown nowhere; a later uncut response shows t's successor.
            R's request started before t's produce was acknowledged, so R
            may have been built before t was appended: its partition-0
            section may end at c (the cut in another section), with t in
            the later response, dropped there. The same export comes from
            t past R's cut. Not provable: t must count as lost.
  proven    The same, but t's produce was acknowledged before R's request
            started: the broker had t when R was built, so R's section
            runs from c (offset 10) through t, and t, shown nowhere after
            c, the last record before the cut, lies past it. Excused.
  other_partition
            As `proven`, but t is in partition 1, of which R shows
            nothing: whether its section came before c's (t dropped) or
            after the cut is not in the export. Lost.
  no_response
            As `proven`, but t's Produce record has no response (no
            status, no latency): nothing shows when t was appended. Lost.
  no_partition
            As `proven`, but t's truth has no partition or offset: its
            place in R is unknown. Lost.
  large_response
            As `proven`, but R is 1 MiB or more: the broker's per-partition
            limit (`max.partition.fetch.bytes`) may have ended c's section
            at c. Lost.
  no_fetch_latency
            As `proven`, but R has no latency: when its request left is
            unknown. Lost.
  ack_at_request
            t's produce acknowledged exactly when R's request left: not
            before it. Lost.
  ack_after_request
            Acknowledged 1 ns after R's request left. Lost.
  empty_small
            As `proven`, plus an uncut response in t's window that names
            t's topic and shows nothing (a long poll that expired), smaller
            than t's value (truth `size`): it cannot have carried t.
            Excused.
  empty_large
            The same response, as large as t's value: it could have carried
            t and lost it. Lost.
  empty_no_size
            The small response, but t's truth has no `size`: any such
            response could have carried t. Lost.

The cases above run with every loss counter at zero. The `sized_*` cases
run with a loss counter non-zero (`capture_truncated_total`, as traffic of
other connections on the node can make it), which withholds the rule
above. A cut response R shows records 1 (offset 10) and 2 (offset 11),
each with a pad of truth `pad` bytes, 2 cut short; t is record 3 (offset
12), acknowledged before R's request left, shown nowhere:
  sized_proven
            The pads of 1 and 2 (truth `pad`, bytes exported verbatim)
            alone are at least the cap: t starts past it in R's text,
            whatever the capture lost. Excused.
  sized_short
            Their pads are one byte below the cap: t may start before it,
            its absence then the capture's. Lost.
  sized_no_pad
            As `sized_proven`, but the truth has no `pad`. Lost.
  sized_unacked
            As `sized_proven`, but t's produce was acknowledged after R's
            request left: R may not carry it. Lost.
  sized_other_partition
            As `sized_proven`, but t is in partition 1. Lost.
  sized_lossless
            `sized_short` with every loss counter zero: the rule above
            (t follows 2, the last record before the cut). Excused.
  sized_dropped_inside
            R shows 1 and 3; 2 is missing, lost inside R before the cap
            (the capture's loss, not the cap's). Lost.
  sized_no_fetch_latency
            As `sized_proven`, but R has no latency. Lost.
  sized_large_response
            As `sized_proven`, but R is 1 MiB or more. Lost.
  sized_pad_altered
            As `sized_proven`, but R's text does not show record 1's pad
            verbatim (compressed or rewritten): the pads are not proven
            bytes of the text. Lost.
  sized_rewind
            As `sized_proven`, but the truth holds one partition offset
            twice (the consumer was delivered a record again: a rewind).
            The scorer refuses to score.

Usage: python3 -I test_score_mq.py [SCORER]   (default: score_mq.py beside
this file). Exits non-zero on any failed case.
"""
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCORER = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "score_mq.py")
CAP = 256
TOPIC = "o3.a"
LOSS_COUNTERS = ("kernel_ringbuf_drops_total", "tcp_reorder_gaps_total",
                 "capture_truncated_total", "drops_parser_error_total",
                 "events_dropped_total", "drops_channel_full_total",
                 "drops_export_full_total", "drops_rate_limit_total",
                 "drops_panic_total", "worker_restarts_total", "reader_restarts_total",
                 "parser_state_drops_total")
MS = 1_000_000


def value(n):
    return json.dumps({"id": f"tok_{n}_", "seq": n})


def produce(n, start, ack, answered=True):
    e = {"protocol": "kafka", "method": "Produce", "path": TOPIC,
         "request_body": f"k-tok_{n}_\n{value(n)}", "timestamp_ns": ack}
    if answered:
        e.update(status=0, latency_ns=ack - start)
    return e


def fetch(text, start, end, size, port):
    e = {"protocol": "kafka", "method": "Fetch", "path": TOPIC, "status": 0,
         "payload_text": text, "response_size_bytes": size,
         "timestamp_ns": end, "src_port": 9092, "dst_port": port}
    if start is not None:
        e["latency_ns"] = end - start
    return e


R_START = 160 * MS  # when R's request left


def fixture(t_ack=150 * MS, t_partition=0, answered=True, r_size=4 * CAP, r_latency=True,
            empty=None, sized=True):
    """(truth, export) of records 1 (c), 2 (t), 3 (t's successor); `empty`:
    the size of an uncut response in t's window that shows nothing."""
    truth, export = [], []
    parts = {1: (0, 10), 2: (t_partition, 11), 3: (0, 12)}
    for n, (part, off) in parts.items():
        truth.append({"id": f"tok_{n}_", "proto": "kafka", "kind": "produce",
                      "verb": "Produce", "path": TOPIC, "status": 0,
                      "tokens": [f"tok_{n}_"], "pii": [], "via": "single"})
        where = {} if part is None else {"partition": part, "offset": off}
        if sized:
            where["size"] = len(value(n).encode())
        truth.append({"id": f"fetch:tok_{n}_", "proto": "kafka", "kind": "fetch",
                      "verb": "Fetch", "path": TOPIC, "status": 0,
                      "tokens": [f"tok_{n}_"], "pii": [], "via": "consume", **where})
    export.append(produce(1, 100 * MS, 110 * MS))
    export.append(produce(2, t_ack - 10 * MS, t_ack, answered))
    export.append(produce(3, 300 * MS, 310 * MS))
    # R: record 1 whole, then the cut inside a record whose token it took.
    cut_text = f"k-tok_1_\n{value(1)}\n" + "{" + "x" * (CAP - len(value(1)) - 11)
    assert len(cut_text.encode()) <= CAP
    export.append(fetch(cut_text, R_START if r_latency else None, 260 * MS, r_size, 40001))
    # A later uncut response with record 3 alone.
    export.append(fetch(f"k-tok_3_\n{value(3)}", 320 * MS, 400 * MS, 120, 40001))
    if empty is not None:
        export.append(fetch("", 270 * MS, 300 * MS, empty, 40001))
    return truth, export


def sized_fixture(pad, with_pad=True, t_ack=150 * MS, t_partition=0, r_latency=True,
                  r_size=None, drop_inside=False, pad_char="x", rewind=False):
    """(truth, export): R shows records 1 and 2 (pads of `pad` bytes, 2 cut
    short); t is record 3, shown nowhere; record 4, its successor, is in a
    later uncut response. `drop_inside`: R shows 1 and 3 instead, and 2 is
    missing (lost inside R, before the cap). `pad_char`: the character R's
    text shows in record 1's pad (not "x": the pad not verbatim).
    `rewind`: record 4's truth holds record 3's partition offset."""
    truth, export = [], []
    parts = {1: (0, 10), 2: (0, 11), 3: (t_partition, 12), 4: (0, 12 if rewind else 13)}
    padded = {n: json.dumps({"id": f"tok_{n}_", "seq": n, "pad": "x" * pad})
              for n in parts}
    for n, (part, off) in parts.items():
        truth.append({"id": f"tok_{n}_", "proto": "kafka", "kind": "produce",
                      "verb": "Produce", "path": TOPIC, "status": 0,
                      "tokens": [f"tok_{n}_"], "pii": [], "via": "single"})
        where = {"partition": part, "offset": off, "size": len(padded[n].encode())}
        if with_pad:
            where["pad"] = pad
        truth.append({"id": f"fetch:tok_{n}_", "proto": "kafka", "kind": "fetch",
                      "verb": "Fetch", "path": TOPIC, "status": 0,
                      "tokens": [f"tok_{n}_"], "pii": [], "via": "consume-cut", **where})
    for n, ack in ((1, 100 * MS), (2, 120 * MS), (3, t_ack), (4, 310 * MS)):
        e = produce(n, ack - 10 * MS, ack)
        e["request_body"] = f"k-tok_{n}_\n{padded[n]}"
        export.append(e)
    # R: record 1 whole, record 2's key and the head of its value, cut at
    # the cap inside the pad (the partial token dropped).
    second = 3 if drop_inside else 2
    text = (f"k-tok_1_\n{padded[1].replace('x', pad_char)}"
            f"\nk-tok_{second}_\n{padded[second]}")
    assert len(text.encode()) > CAP
    text = text[:CAP].rstrip("x")
    export.append(fetch(text, R_START if r_latency else None, 260 * MS,
                        r_size or 4 * len(padded[1]), 40001))
    export.append(fetch(f"k-tok_4_\n{padded[4]}", 320 * MS, 400 * MS, 200 + pad, 40001))
    return truth, export


# A loss counter non-zero, which withholds the last-record rule.
LOSSY = {"capture_truncated_total": 5}
PAD_OVER = CAP // 2  # the pads of records 1 and 2 together: the cap
PAD_UNDER = CAP // 2 - 1

CASES = {
    # name: (fixture arguments, expected (lost, past body cap))
    "unproven": ({"t_ack": 210 * MS}, (1, 0)),
    "proven": ({}, (0, 1)),
    "other_partition": ({"t_partition": 1}, (1, 0)),
    "no_response": ({"answered": False}, (1, 0)),
    "no_partition": ({"t_partition": None}, (1, 0)),
    "large_response": ({"r_size": 1 << 20}, (1, 0)),
    "no_fetch_latency": ({"r_latency": False}, (1, 0)),
    "ack_at_request": ({"t_ack": R_START}, (1, 0)),
    "ack_after_request": ({"t_ack": R_START + 1}, (1, 0)),
    "empty_small": ({"empty": len(value(2)) - 1}, (0, 1)),
    "empty_large": ({"empty": len(value(2))}, (1, 0)),
    "empty_no_size": ({"empty": len(value(2)) - 1, "sized": False}, (1, 0)),
    # name: (arguments, expected, fixture, loss counters)
    "sized_proven": ({"pad": PAD_OVER}, (0, 1), sized_fixture, LOSSY),
    "sized_short": ({"pad": PAD_UNDER}, (1, 0), sized_fixture, LOSSY),
    "sized_no_pad": ({"pad": PAD_OVER, "with_pad": False}, (1, 0), sized_fixture, LOSSY),
    "sized_unacked": ({"pad": PAD_OVER, "t_ack": R_START + 1}, (1, 0), sized_fixture, LOSSY),
    "sized_other_partition": ({"pad": PAD_OVER, "t_partition": 1}, (1, 0), sized_fixture,
                              LOSSY),
    "sized_lossless": ({"pad": PAD_UNDER}, (0, 1), sized_fixture, {}),
    "sized_dropped_inside": ({"pad": PAD_OVER, "drop_inside": True}, (1, 0), sized_fixture,
                             LOSSY),
    "sized_no_fetch_latency": ({"pad": PAD_OVER, "r_latency": False}, (1, 0), sized_fixture,
                               LOSSY),
    "sized_large_response": ({"pad": PAD_OVER, "r_size": 1 << 20}, (1, 0), sized_fixture,
                             LOSSY),
    "sized_pad_altered": ({"pad": PAD_OVER, "pad_char": "y"}, (1, 0), sized_fixture, LOSSY),
    # The scorer refuses the truth: no score at all.
    "sized_rewind": ({"pad": PAD_OVER, "rewind": True}, None, sized_fixture, LOSSY),
}


def run(name, args, d, build=fixture, loss=None):
    truth, export = build(**args)
    paths = {k: os.path.join(d, f"{name}-{k}") for k in ("truth", "export", "metrics", "cfg")}
    with open(paths["truth"], "w") as f:
        f.writelines(json.dumps(t) + "\n" for t in truth)
    with open(paths["export"], "w") as f:
        f.writelines(json.dumps(e) + "\n" for e in export)
    with open(paths["metrics"], "w") as f:
        f.writelines(f"panopticon_{c} {(loss or {}).get(c, 0)}\n" for c in LOSS_COUNTERS)
    with open(paths["cfg"], "w") as f:
        f.write(f"max_body_bytes = {CAP}\n")
    out = subprocess.run(
        [sys.executable, "-I", SCORER, paths["truth"], paths["export"],
         "--agent-config", paths["cfg"], "--metrics", paths["metrics"]],
        capture_output=True, text=True)
    m = re.search(r"fetch: recall=.* lost=(\d+) past body cap=(\d+)", out.stdout)
    if not m:
        return None, out.stdout + out.stderr
    return (int(m.group(1)), int(m.group(2))), out.stdout


def main():
    failed = 0
    with tempfile.TemporaryDirectory() as d:
        for name, (args, want, *how) in CASES.items():
            got, out = run(name, args, d, *how)
            ok = got == want
            failed += not ok
            print(f"{'ok  ' if ok else 'FAIL'} {name}: (lost, past body cap) "
                  f"want {want} got {got}")
            if not ok:
                print("    " + out.strip().replace("\n", "\n    "))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
