#!/usr/bin/env python3
"""Observe receive-queue drops and read truncation on private Linux loopback sockets."""

import platform
import socket
import struct
import sys

BURST = 64
PAYLOAD_SIZE = 512
COUNTER = struct.Struct("=I")


def receive(receiver, option, size=PAYLOAD_SIZE):
    data, messages, flags, _ = receiver.recvmsg(size, socket.CMSG_SPACE(COUNTER.size))
    if flags & socket.MSG_CTRUNC:
        raise RuntimeError("Ancillary data was truncated")
    for level, kind, value in messages:
        if level == socket.SOL_SOCKET and kind == option:
            return data, flags, COUNTER.unpack(value)[0]
    return data, flags, None


def main():
    if not sys.platform.startswith("linux"):
        sys.exit("This lab requires Linux.")
    option = getattr(socket, "SO_RXQ_OVFL", None)
    if option is None:
        if platform.machine() != "x86_64":
            sys.exit("This Python lacks SO_RXQ_OVFL and this architecture has no lab fallback.")
        option = 40  # Linux x86-64 socket UAPI.

    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
    ):
        receiver.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        receiver.setsockopt(socket.SOL_SOCKET, option, 1)
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(2)
        sender.connect(receiver.getsockname())
        print(f"SO_RCVBUF={receiver.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)}")

        sender.send(b"baseline")
        data, flags, drops = receive(receiver, option)
        if data != b"baseline" or flags & socket.MSG_TRUNC or drops not in (None, 0):
            sys.exit("Unexpected baseline")

        for index in range(BURST):
            sender.send(index.to_bytes(2, "big") + b"x" * (PAYLOAD_SIZE - 2))

        receiver.setblocking(False)
        received = set()
        while True:
            try:
                data, flags, _ = receive(receiver, option)
            except BlockingIOError:
                break
            if len(data) != PAYLOAD_SIZE or flags & socket.MSG_TRUNC:
                sys.exit("Unexpected burst payload")
            received.add(int.from_bytes(data[:2], "big"))

        receiver.settimeout(2)
        sender.send(b"after-drain")
        data, flags, drops = receive(receiver, option)
        print(f"Burst sent={BURST}, dequeued={len(received)}, socket drops={drops}")
        if (data != b"after-drain" or flags & socket.MSG_TRUNC or
                drops != BURST - len(received) or not 0 < len(received) < BURST):
            sys.exit("Did not observe the expected socket drop accounting")

        sender.send(b"0123456789")
        data, flags, after = receive(receiver, option, size=4)
        truncated = bool(flags & socket.MSG_TRUNC)
        print(f"Short read={data!r}, MSG_TRUNC={truncated}, socket drops={after}")
        if data != b"0123" or not truncated or after != drops:
            sys.exit("Did not observe the expected truncation control")

    print("PASS: control, receive-queue drops, and application truncation")


if __name__ == "__main__":
    main()
