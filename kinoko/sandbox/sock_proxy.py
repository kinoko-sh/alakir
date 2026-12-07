#!/usr/bin/env python3
"""Minimal HTTP-to-ALAKIR_SOCK bridge running inside a real Alakir allocation.

Allows the Kinoko DST driver in the `client` container to issue requests through each
allocation's genuine identity-bound `ALAKIR_SOCK` Unix socket on `n1`/`n2`/`n3`.
"""

import http.client
import http.server
import os
import socket
import socketserver


ALAKIR_SOCK = os.environ["ALAKIR_SOCK"]
PORT = int(os.environ.get("PORT", "8080"))


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, unix_path: str, timeout: float = 15.0):
        super().__init__("localhost", timeout=timeout)
        self._unix_path = unix_path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._unix_path)
        self.sock = sock


class BridgeHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def _forward(self):
        if self.path == "/healthz":
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return

        length = int(self.headers.get("Content-Length", "0"))
        req_body = self.rfile.read(length) if length > 0 else None
        fwd_headers = {}
        if "Content-Type" in self.headers:
            fwd_headers["Content-Type"] = self.headers["Content-Type"]

        conn = UnixHTTPConnection(ALAKIR_SOCK, timeout=15.0)
        try:
            conn.request(self.command, self.path, body=req_body, headers=fwd_headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            self.send_response(resp.status)
            ct = resp.getheader("Content-Type", "application/json")
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(resp_body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(resp_body)
        except Exception as e:
            err = f'{{"error":"sock bridge: {e}"}}'.encode("utf-8")
            self.send_response(502)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(err)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(err)
        finally:
            conn.close()

    do_GET = _forward
    do_POST = _forward
    do_PUT = _forward
    do_DELETE = _forward
    do_HEAD = _forward


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    srv = ThreadedHTTPServer(("0.0.0.0", PORT), BridgeHandler)
    srv.serve_forever()
