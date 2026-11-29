"""A stand-in OTLP/gRPC collector for run_modes.sh: accepts every unary
call (the agent's TraceService/Export), answers with an empty message (a
valid, empty ExportTraceServiceResponse) and appends each request's raw
protobuf bytes to OUT. Strings travel verbatim in protobuf, so score_modes.py
searches OUT for planted values and request ids like any other sink, with no
OTLP schema. Writes OUT.count (calls so far, by method) after every call.

Usage: otlp_sink.py ADDR OUT      (e.g. 127.0.0.1:14317 otlp.bin)
Needs grpcio. Runs until SIGTERM / SIGINT.
"""
import collections
import json
import signal
import sys
import threading
from concurrent import futures

import grpc

addr, out_path = sys.argv[1], sys.argv[2]
lock = threading.Lock()
calls = collections.Counter()
out = open(out_path, "ab")


def export(request, context, method):
    with lock:
        out.write(request)
        out.write(b"\n")
        out.flush()
        calls[method] += 1
        with open(out_path + ".count", "w") as f:
            json.dump(calls, f)
    return b""


class Handler(grpc.GenericRpcHandler):
    def service(self, details):
        method = details.method
        # No (de)serializers: the request arrives as bytes, the reply goes as bytes.
        return grpc.unary_unary_rpc_method_handler(lambda req, ctx: export(req, ctx, method))


server = grpc.server(futures.ThreadPoolExecutor(max_workers=4))
server.add_generic_rpc_handlers((Handler(),))
if not server.add_insecure_port(addr):
    sys.exit(f"cannot listen on {addr}")
server.start()
with open(out_path + ".count", "w") as f:
    json.dump(calls, f)
print(f"otlp sink listening on {addr}", flush=True)
done = threading.Event()
signal.signal(signal.SIGTERM, lambda *a: done.set())
signal.signal(signal.SIGINT, lambda *a: done.set())
done.wait()
server.stop(2).wait()
out.close()
