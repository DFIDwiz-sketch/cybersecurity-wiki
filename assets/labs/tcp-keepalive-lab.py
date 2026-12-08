#!/usr/bin/env python3
"""Show that a read deadline can expire on a healthy Linux loopback TCP socket."""

import platform
import socket
import sys
import time


READ_TIMEOUT = 0.15
IDLE_SECONDS = 10


def run_control(enabled):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(2.0)
        with socket.create_connection(listener.getsockname(), timeout=2.0) as client:
            peer, _ = listener.accept()
            with peer:
                client.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, enabled)
                if enabled:
                    for option, value in (
                        (socket.TCP_KEEPIDLE, IDLE_SECONDS),
                        (socket.TCP_KEEPINTVL, 2),
                        (socket.TCP_KEEPCNT, 3),
                    ):
                        client.setsockopt(socket.IPPROTO_TCP, option, value)
                        if client.getsockopt(socket.IPPROTO_TCP, option) != value:
                            raise SystemExit("socket option readback mismatch")
                actual = client.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)
                if actual != enabled:
                    raise SystemExit(f"unexpected SO_KEEPALIVE value {actual}")

                client.settimeout(READ_TIMEOUT)
                started = time.monotonic()
                try:
                    client.recv(1)
                except socket.timeout:
                    elapsed = time.monotonic() - started
                else:
                    raise SystemExit("expected a read timeout while the peer was silent")

                # The peer is controlled by this same script. It has not closed.
                # Send only after the first recv times out, with no timing race.
                peer.settimeout(2.0)
                client.settimeout(2.0)
                peer.sendall(b"x")
                if client.recv(1) != b"x":
                    raise SystemExit("the same socket did not receive the later byte")
                print(f"SO_KEEPALIVE={actual}: read timeout after {elapsed:.3f}s, then received x on same socket")


def main():
    if not sys.platform.startswith("linux") or not all(
        hasattr(socket, key) for key in ("TCP_KEEPIDLE", "TCP_KEEPINTVL", "TCP_KEEPCNT")
    ):
        raise SystemExit("Requires Linux with TCP keepalive socket options")
    print(f"Python {platform.python_version()}, Linux {platform.release()}")
    run_control(0)
    run_control(1)
    print("PASS 2/2 loopback timeout controls")


if __name__ == "__main__":
    main()
