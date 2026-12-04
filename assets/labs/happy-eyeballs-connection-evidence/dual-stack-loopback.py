"""Compare curl selections using HTTP listeners bound only to loopback."""
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, HTTPServer
import socket
import subprocess
from threading import Thread


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        family = "IPv6" if self.server.address_family == socket.AF_INET6 else "IPv4"
        body = (family + "\n").encode("ascii")
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class IPv6Server(HTTPServer):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()


def start(server, cleanup):
    server.server_activate()
    worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    worker.start()
    cleanup.callback(worker.join)
    cleanup.callback(server.shutdown)


def run_case(name, listen_v4, listen_v6, show_trace):
    with ExitStack() as cleanup:
        v4 = cleanup.enter_context(HTTPServer(("127.0.0.1", 0), Handler, False))
        v4.server_bind()
        port = v4.server_port
        v6 = cleanup.enter_context(IPv6Server(("::1", port), Handler, False))
        v6.server_bind()

        if listen_v4:
            start(v4, cleanup)
        if listen_v6:
            start(v6, cleanup)

        result = subprocess.run(
            [
                "curl", "-q", "--noproxy", "*", "--http1.1", "--silent",
                "--show-error", "--verbose", "--max-time", "3",
                "--resolve", f"dual.test:{port}:[::1],127.0.0.1",
                "--write-out", "peer=%{remote_ip}\n", f"http://dual.test:{port}/",
            ],
            check=True, timeout=5, text=True, capture_output=True,
        )
        family, peer = result.stdout.splitlines()
        expected_peer = {"IPv4": "peer=127.0.0.1", "IPv6": "peer=::1"}
        allowed = {"IPv4": listen_v4, "IPv6": listen_v6}
        if not allowed.get(family) or peer != expected_peer[family]:
            raise RuntimeError(f"Unexpected peer and response for {name}: {result.stdout!r}")
        print(f"{name}: {family}, {peer}", flush=True)
        if show_trace:
            print(result.stderr, end="", flush=True)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trace", action="store_true", help="print curl's verbose trace")
    args = parser.parse_args()
    run_case("dual", True, True, args.trace)
    run_case("ipv4-only", True, False, args.trace)
    run_case("ipv6-only", False, True, args.trace)
