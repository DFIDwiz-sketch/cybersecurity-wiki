#!/usr/bin/env python3
"""Observe one bounded TCP loopback flow pause and recover on Linux."""
import socket
import subprocess
import time


PAYLOAD = b"A" * (64 * 1024)


def sender_snapshot(sock):
    source_port = sock.getsockname()[1]
    target_port = sock.getpeername()[1]
    return subprocess.check_output(
        ["ss", "-tnoi", f"( sport = :{source_port} and dport = :{target_port} )"],
        text=True, timeout=2,
    )


def wait_for_persist(sock):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        snapshot = sender_snapshot(sock)
        if "timer:(persist," in snapshot:
            return snapshot
        time.sleep(0.05)
    raise RuntimeError("No persist timer observed before the lab deadline")


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        with socket.create_connection(listener.getsockname(), timeout=3) as sender:
            receiver, _ = listener.accept()
            with receiver:
                receiver.settimeout(3)
                sender.sendall(PAYLOAD)
                print("Send queued locally; waiting for receiver backpressure.")
                print(wait_for_persist(sender).rstrip())
                sender.shutdown(socket.SHUT_WR)
                chunks = []
                remaining = len(PAYLOAD)
                while remaining:
                    chunk = receiver.recv(min(8192, remaining))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    remaining -= len(chunk)
                if b"".join(chunks) != PAYLOAD:
                    raise RuntimeError("Received bytes differ from the lab payload")
                if receiver.recv(1) != b"":
                    raise RuntimeError("Expected EOF after the payload")
                print(f"Recovered {len(PAYLOAD)} bytes and observed EOF.")


if __name__ == "__main__":
    main()
