#!/usr/bin/env python3
"""Read socketpair peer credentials and exercise a toy authorization decision."""

import json
import os
import socket
import struct
import sys


UCRED = struct.Struct("@iII")


def peer_credentials(sock):
    data = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, UCRED.size)
    return UCRED.unpack(data)


def exercise(label, operation, allowed_uid, expected):
    client, service = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with client, service:
        client.settimeout(3)
        service.settimeout(3)
        request = {"label": label, "operation": operation}
        client.sendall(json.dumps(request).encode() + b"\n")
        with service.makefile("rb") as stream:
            line = stream.readline(256)
        if not line.endswith(b"\n") or json.loads(line) != request:
            raise AssertionError("Unexpected request")

        pid, uid, gid = peer_credentials(service)
        if (pid, uid, gid) != (os.getpid(), os.geteuid(), os.getegid()):
            raise AssertionError(f"Unexpected peer snapshot: {(pid, uid, gid)}")
        if peer_credentials(client) != (pid, uid, gid):
            raise AssertionError("Expected matching endpoints created by this process")
        allowed = uid == allowed_uid and request["operation"] == "read-status"
        result = "ALLOW" if allowed else "DENY"
        if result != expected:
            raise AssertionError(f"{label}/{operation}: {result} != {expected}")
        print(f"label={label} operation={operation} peer={pid}/{uid}/{gid} {result}")


def main():
    if not sys.platform.startswith("linux") or not hasattr(socket, "SO_PEERCRED"):
        raise SystemExit("This lab needs Linux and Python with SO_PEERCRED.")
    uid = os.geteuid()
    exercise("observer", "read-status", uid, "ALLOW")
    exercise("administrator", "read-status", uid, "ALLOW")
    exercise("administrator", "restart-service", uid, "DENY")
    exercise("observer", "read-status", uid + 1, "DENY")
    print("4 AF_UNIX peer credential cases passed")


if __name__ == "__main__":
    main()
