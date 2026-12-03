#!/usr/bin/env python3
"""Exercise HTTP/1.1 interim responses with curl on an ephemeral loopback port."""

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
import re
import subprocess
from threading import Thread


PAYLOAD = "lab-message"
METRICS = re.compile(r"^final=(\d+) uploaded=(\d+)$", re.MULTILINE)


class LabHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def handle_expect_100(self):
        if self.path == "/reject":
            self.send_error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            return False
        if self.path == "/wait":
            # Process this request without emitting 100.
            return True
        return super().handle_expect_100()

    def finish_response(self, status):
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

    def do_POST(self):
        if self.path not in {"/continue", "/wait"}:
            self.finish_response(HTTPStatus.NOT_FOUND)
            return
        self.connection.settimeout(3)
        if self.headers.get("Content-Length") != str(len(PAYLOAD)):
            self.finish_response(HTTPStatus.BAD_REQUEST)
            return
        received = self.rfile.read(len(PAYLOAD))
        status = HTTPStatus.CREATED if received == PAYLOAD.encode() else HTTPStatus.BAD_REQUEST
        self.finish_response(status)

    def do_GET(self):
        if self.path not in {"/hints-ok", "/hints-fail"}:
            self.finish_response(HTTPStatus.NOT_FOUND)
            return
        for asset in ("style.css", "layout.css"):
            self.send_response_only(103, "Early Hints")
            self.send_header("Link", f"</{asset}>; rel=preload; as=style")
            self.end_headers()
        final = HTTPStatus.OK if self.path == "/hints-ok" else HTTPStatus.SERVICE_UNAVAILABLE
        self.finish_response(final)


def run_case(base, path, expected_statuses, expected_upload, expect_timeout=None):
    options = ["curl", "-q", "--noproxy", "*", "--http1.1",
               "--silent", "--show-error", "--max-time", "5",
               "--dump-header", "-", "--output", os.devnull,
               "--write-out", "final=%{http_code} uploaded=%{size_upload}\n"]
    if expect_timeout is not None:
        options += ["--expect100-timeout", str(expect_timeout),
                    "--header", "Expect: 100-continue", "--data-binary", PAYLOAD]
    result = subprocess.run(options + [base + path], check=True,
                            capture_output=True, text=True, timeout=7)
    statuses = [int(value) for value in
                re.findall(r"^HTTP/1\.1 (\d{3})", result.stdout, re.MULTILINE)]
    match = METRICS.search(result.stdout)
    observed = (statuses, int(match[1]), int(match[2])) if match else None
    expected = (expected_statuses, expected_statuses[-1], expected_upload)
    if observed != expected:
        raise AssertionError(f"{path}: expected {expected!r}, observed {observed!r}")
    print(f"{path}: blocks={statuses}, final={match[1]}, uploaded={match[2]}")


def main():
    with HTTPServer(("127.0.0.1", 0), LabHandler) as server:
        base = f"http://127.0.0.1:{server.server_port}"
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            run_case(base, "/continue", [100, 201], len(PAYLOAD), 2)
            run_case(base, "/reject", [413], 0, 2)
            run_case(base, "/wait", [201], len(PAYLOAD), 0.2)
            run_case(base, "/hints-ok", [103, 103, 200], 0)
            run_case(base, "/hints-fail", [103, 103, 503], 0)
        finally:
            server.shutdown()
            thread.join()
    print("5 loopback cases passed")


if __name__ == "__main__":
    main()
