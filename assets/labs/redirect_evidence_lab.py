"""Compare curl redirect behavior on a disposable loopback HTTP/1.1 server."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import shutil
import subprocess
import threading


BODY = b"demo=sample"
REDIRECTS = (301, 302, 303, 307, 308)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        self.handle_request()

    def do_GET(self):
        self.handle_request()

    def handle_request(self):
        size = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(size)
        if self.path == "/receipt":
            status = 200
        elif self.path == "/forms/created":
            status = 201
        else:
            status = {f"/forms/{code}": code for code in REDIRECTS}.get(self.path, 404)

        self.server.events.append((self.command, self.path, status, body))
        self.send_response(status)
        if status in (*REDIRECTS, 201):
            self.send_header("Location", "../receipt")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format, *args):
        pass


def run_case(curl, server, path, status, follow=False, next_method=None):
    server.events.clear()
    address = f"http://127.0.0.1:{server.server_port}{path}"
    command = [
        curl, "-q", "--noproxy", "*", "--http1.1", "--max-time", "5",
        "--silent", "--show-error", "--output", os.devnull,
        "--write-out", "%{http_code} %{num_redirects}",
        "--data-binary", BODY.decode("ascii"),
    ]
    if follow:
        command += ["--location", "--max-redirs", "3"]
    result = subprocess.run(
        [*command, address], check=True, capture_output=True, text=True, timeout=8
    )
    expected = [("POST", path, status, BODY)]
    if next_method:
        next_body = BODY if next_method == "POST" else b""
        expected.append((next_method, "/receipt", 200, next_body))
    expected_summary = "200 1" if next_method else f"{status} 0"
    observed = list(server.events)
    if observed != expected or result.stdout.strip() != expected_summary:
        raise RuntimeError(
            f"{path}, follow={follow}: expected {expected!r} / {expected_summary}, "
            f"observed {observed!r} / {result.stdout.strip()}"
        )
    for method, target, event_status, body in observed:
        print(json.dumps({
            "request_method": method,
            "path": target,
            "response_status": event_status,
            "body_bytes": len(body),
        }))
    print(f"PASS {path}, follow={follow}")


def main():
    curl = shutil.which("curl")
    if not curl:
        raise SystemExit("curl is required on PATH.")
    print(subprocess.check_output([curl, "-q", "--version"], text=True).splitlines()[0])
    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.events = []
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            run_case(curl, server, "/forms/303", 303)
            for status in REDIRECTS:
                method = "GET" if status in (301, 302, 303) else "POST"
                run_case(curl, server, f"/forms/{status}", status, True, method)
            run_case(curl, server, "/forms/created", 201, True)
            print("7 controls passed.")
        finally:
            server.shutdown()
            worker.join()


if __name__ == "__main__":
    main()
