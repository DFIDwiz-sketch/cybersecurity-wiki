#!/usr/bin/env python3
"""Run a loopback HTTP fixture for four Proxy-Status observations.

The server emits prewritten responses; it never acts as a real proxy,
opens upstream connections or parses Structured Fields.
"""
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

RESPONSES = {
    "/ok": (200, ("gateway; received-status=200", "edge; received-status=200")),
    "/forwarded": (504, ("gateway; error=connection_timeout", "edge; received-status=504")),
    "/local": (504, ('edge; error=connection_timeout; details="connect, lab fixture"',)),
    "/quiet": (504, ()),
}

EXPECTED = (
    ("/ok", 200, ["gateway; received-status=200", "edge; received-status=200"]),
    ("/forwarded", 504, ["gateway; error=connection_timeout", "edge; received-status=504"]),
    ("/local", 504, ['edge; error=connection_timeout; details="connect, lab fixture"']),
    ("/quiet", 504, []),
)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        status, values = RESPONSES.get(self.path, (404, ()))
        self.send_response(status)
        for value in values:
            self.send_header("Proxy-Status", value)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format, *args):
        pass


def fetch(port, path):
    connection = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        fields = [value for name, value in response.getheaders()
                  if name.lower() == "proxy-status"]
        response.read()
        return response.status, fields
    finally:
        connection.close()


def main():
    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            for path, status, fields in EXPECTED:
                observed = fetch(server.server_port, path)
                if observed != (status, fields):
                    raise SystemExit(f"{path}: expected {(status, fields)!r}, observed {observed!r}")
                print(f"{path}: HTTP {observed[0]} | {observed[1]}")
        finally:
            server.shutdown()
            worker.join()
    print("4 loopback responses matched")


if __name__ == "__main__":
    main()
