"""Observe TCP half-close and reset using disposable IPv4 loopback connections."""
from contextlib import contextmanager
import errno
import socket
import struct
import sys
import time


# Linux include/net/tcp_states.h, exposed by the first byte of TCP_INFO.
TCP_FIN_WAIT2 = 5
TCP_CLOSE_WAIT = 8


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


@contextmanager
def peers():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(3)
        with socket.create_connection(listener.getsockname(), timeout=3) as client:
            server, _ = listener.accept()
            with server:
                server.settimeout(3)
                yield client, server


def receive_to_eof(sock):
    collected = bytearray()
    while len(collected) <= 1024:
        data = sock.recv(256)
        if not data:
            return bytes(collected)
        collected.extend(data)
    raise RuntimeError("unexpected output from disposable peer")


def state(sock):
    return sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0]


def wait_state(sock, expected):
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        observed = state(sock)
        if observed == expected:
            return
        time.sleep(0.01)
    raise RuntimeError(f"TCP_INFO state {state(sock)} did not reach {expected}")


def half_close():
    request = b"status?\n"
    response = b"ready\n"
    with peers() as (client, server):
        client.sendall(request)
        client.shutdown(socket.SHUT_WR)
        require(receive_to_eof(server) == request, "server did not read request plus EOF")
        print("PASS server read request followed by EOF")

        wait_state(client, TCP_FIN_WAIT2)
        wait_state(server, TCP_CLOSE_WAIT)
        print("PASS client FIN-WAIT-2 / server CLOSE-WAIT")

        server.sendall(response)
        server.shutdown(socket.SHUT_WR)
        require(receive_to_eof(client) == response, "client did not read response plus EOF")
        print("PASS reverse data arrived after the first EOF")


def abortive_close():
    with peers() as (client, server):
        # Linux struct linger has two int fields. This affects only the demo socket.
        server.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        server.close()
        try:
            client.recv(1)
        except ConnectionResetError as error:
            require(error.errno == errno.ECONNRESET, f"unexpected error {error}")
            print("PASS abortive-close peer saw ECONNRESET")
            return
        raise RuntimeError("abortive-close test did not observe a reset")


if __name__ == "__main__":
    if sys.platform != "linux" or not hasattr(socket, "TCP_INFO"):
        raise SystemExit("This lab requires Linux TCP_INFO and IPv4 loopback.")
    half_close()
    abortive_close()
    print("4 controls passed.")
