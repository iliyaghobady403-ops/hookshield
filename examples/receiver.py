#!/usr/bin/env python3
"""Tiny local webhook receivers (secure and deliberately vulnerable) to try 'hookshield probe' against.

    python examples/receiver.py --mode secure     --provider stripe --port 4242
    python examples/receiver.py --mode vulnerable --provider stripe --port 4243
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from hookshield.providers import get_provider  # noqa: E402

MODES = ("secure", "vulnerable", "prefix", "no-tolerance", "crash", "reject-all")


def make_server(mode: str, provider_name: str, secret: str, port: int = 0) -> ThreadingHTTPServer:
    provider = get_provider(provider_name)
    seen: set = set()
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _reply(self, code):
            self.send_response(code)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            headers = {k: v for k, v in self.headers.items()}
            sig = self.headers.get(provider.sig_header)
            url = f"http://{self.headers.get('Host')}{self.path}"
            if mode == "reject-all":
                return self._reply(401)
            if mode == "vulnerable":  # only checks that *a* signature header exists
                return self._reply(200 if sig is not None else 401)
            if mode == "secure":
                ok, _ = provider.verify(secret, body, headers, url=url, tolerance=300)
                if not ok:
                    return self._reply(400)
                with lock:
                    if sig in seen:
                        return self._reply(409)
                    seen.add(sig)
                return self._reply(200)
            if mode == "no-tolerance":
                ok, reason = provider.verify(secret, body, headers, url=url, tolerance=10 ** 9)
                return self._reply(200 if ok else 400)
            if mode == "crash":
                ok, _ = provider.verify(secret, body, headers, url=url)
                if not ok:
                    raise RuntimeError("boom")  # BaseHTTPRequestHandler turns this into a dropped connection
                return self._reply(200)
            if mode == "prefix":  # classic bug: expected.startswith(received), no timestamp check
                if sig is None:
                    return self._reply(401)
                ok, _ = provider.verify(secret, body, headers, url=url, tolerance=10 ** 9)
                good = provider.sign(secret, body, url=url, ts=int(dict(p.split("=", 1) for p in sig.split(",") if "=" in p).get("t", 0))
                                     if provider.name == "stripe" else None)[provider.sig_header]
                received = sig.split("v1=")[-1] if provider.name == "stripe" else sig
                expected = good.split("v1=")[-1] if provider.name == "stripe" else good
                return self._reply(200 if expected.startswith(received) else 401)
            return self._reply(500)

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=MODES, default="secure")
    ap.add_argument("--provider", default="stripe")
    ap.add_argument("--port", type=int, default=4242)
    ap.add_argument("--secret", default=os.environ.get("HOOKSHIELD_SECRET", "whsec_demo_local_only"))
    a = ap.parse_args()
    srv = make_server(a.mode, a.provider, a.secret, a.port)
    print(f"{a.mode} {a.provider} receiver on http://127.0.0.1:{a.port}/webhook")
    srv.serve_forever()
