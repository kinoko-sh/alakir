#!/usr/bin/env python3
"""Minimal HTTP echo backend deployed behind Edge Auth in the Kinoko DST cluster."""
import http.server
import json
import os
import socketserver


class EchoHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        headers = {k.lower(): v for k, v in self.headers.items()}
        payload = json.dumps({"path": self.path, "headers": headers}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


def main():
    port = int(os.environ.get("PORT", "8080"))
    Server(("0.0.0.0", port), EchoHandler).serve_forever()


if __name__ == "__main__":
    main()
