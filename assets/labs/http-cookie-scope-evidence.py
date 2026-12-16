#!/usr/bin/env python3
"""Observe cookie matching with curl and a temporary loopback-only HTTP server."""
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread

SHOP = "shop.example.test"
CHILD = "assets.shop.example.test"
HELP = "help.example.test"

# These values are labels. There is no login form, session store, or user data.
RESPONSES = {
    "/seed": (
        "sid=demo-root; Path=/; HttpOnly",
        "sid=demo-admin; Path=/admin; HttpOnly",
        "theme=demo-blue; Domain=example.test; Path=/",
    ),
    "/expire-wrong": ("sid=; Path=/account; Max-Age=0; HttpOnly",),
    "/expire-admin": ("sid=; Path=/admin; Max-Age=0; HttpOnly",),
    "/expire-root": ("sid=; Path=/; Max-Age=0; HttpOnly",),
}


class EchoHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        pairs = (self.headers.get("Cookie") or "").encode("ascii")
        self.send_response(200)
        for cookie in RESPONSES.get(self.path, ()):
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(pairs)))
        self.end_headers()
        self.wfile.write(pairs)

    def log_message(self, format, *args):
        pass


def verify(curl, port, jar):
    def request(host, path):
        result = subprocess.run(
            [curl, "-q", "--noproxy", "*", "--proto", "=http",
             "--max-time", "5", "--fail", "--silent", "--show-error",
             "--resolve", f"{host}:{port}:127.0.0.1",
             "--cookie", str(jar), "--cookie-jar", str(jar),
             f"http://{host}:{port}{path}"],
            capture_output=True, check=True, text=True, timeout=8,
        )
        if not jar.is_file():
            raise RuntimeError("curl did not write the temporary cookie jar")
        return Counter(pair.strip() for pair in result.stdout.split(";") if pair.strip())

    theme = "theme=demo-blue"
    root = "sid=demo-root"
    admin = "sid=demo-admin"
    checks = (
        ("fresh jar", SHOP, "/", ()),
        ("root path", SHOP, "/", (root, theme)),
        ("both cookies named sid", SHOP, "/admin/report", (root, admin, theme)),
        ("similar prefix is outside path", SHOP, "/administrator", (root, theme)),
        ("child gets only domain cookie", CHILD, "/admin/report", (theme,)),
        ("sibling gets only domain cookie", HELP, "/admin/report", (theme,)),
        ("different deletion path leaves both", SHOP, "/admin/report", (root, admin, theme)),
        ("matching deletion removes admin cookie", SHOP, "/admin/report", (root, theme)),
        ("root deletion leaves theme only", SHOP, "/admin/report", (theme,)),
    )
    request_before = {
        2: "/seed",
        7: "/expire-wrong",
        8: "/expire-admin",
        9: "/expire-root",
    }
    for number, (label, host, path, expected) in enumerate(checks, 1):
        if number in request_before:
            request(SHOP, request_before[number])
        observed = request(host, path)
        if observed != Counter(expected):
            raise RuntimeError(f"{label}: expected {expected}, received {list(observed.elements())}")
        print(f"{number}. {label}: {', '.join(sorted(observed.elements())) or '(none)'}")
    print(f"{len(checks)}/{len(checks)} checks matched.")


def main():
    curl = shutil.which("curl")
    if not curl:
        raise SystemExit("curl is required on PATH")
    print(subprocess.check_output([curl, "-q", "--version"], text=True).splitlines()[0])
    with TemporaryDirectory(prefix="cookie-scope-") as directory:
        with ThreadingHTTPServer(("127.0.0.1", 0), EchoHandler) as server:
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                verify(curl, server.server_port, Path(directory) / "cookies.txt")
            finally:
                server.shutdown()
                worker.join()


if __name__ == "__main__":
    main()
