#!/usr/bin/env python3
"""A bounded glibc DNS search lab. All DNS packets stay on loopback."""
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading


SOURCE = r"""
#include <arpa/inet.h>
#include <resolv.h>
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    struct __res_state state = {0};
    unsigned char answer[512];

    if (argc != 4)
        return 2;
    state.options = RES_INIT | RES_RECURSE | RES_DEFNAMES | RES_DNSRCH;
    state.retrans = 1;
    state.retry = 1;
    state.ndots = (unsigned int)strtoul(argv[2], NULL, 10);
    state.nscount = 1;
    state.nsaddr_list[0].sin_family = AF_INET;
    state.nsaddr_list[0].sin_port = htons((unsigned short)strtoul(argv[1], NULL, 10));
    state.nsaddr_list[0].sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    state.dnsrch[0] = "dev.lab.test";
    state.dnsrch[1] = "lab.test";

    int size = res_nsearch(&state, argv[3], ns_c_in, ns_t_a, answer, sizeof(answer));
    res_nclose(&state);
    return size < 0;
}

"""
ANSWERS = {"api.lab.test", "api.lab.lab.test", "web.test"}


def reply(query):
    offset = 12
    labels = []
    while query[offset]:
        size = query[offset]
        offset += 1
        labels.append(query[offset:offset + size].decode("ascii"))
        offset += size
    name = ".".join(labels)
    question = query[12:offset + 5]
    present = name in ANSWERS
    # QR, AA and RD, with NXDOMAIN for the negative responses.
    flags = 0x8500 if present else 0x8503
    header = query[:2] + struct.pack("!5H", flags, 1, int(present), 0, 0)
    answer = (b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4)
              + socket.inet_aton("192.0.2.25")) if present else b""
    return name, header + question + answer


def trial(binary, dots, name, expected):
    seen = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("127.0.0.1", 0))
        server.settimeout(0.1)
        stopped = threading.Event()

        def serve():
            while not stopped.is_set():
                try:
                    query, peer = server.recvfrom(512)
                except socket.timeout:
                    continue
                asked, response = reply(query)
                seen.append(asked)
                server.sendto(response, peer)

        worker = threading.Thread(target=serve)
        worker.start()
        try:
            subprocess.run(
                [str(binary), str(server.getsockname()[1]), str(dots), name],
                check=True, timeout=4,
            )
        finally:
            stopped.set()
            worker.join()
    if seen != expected:
        raise SystemExit(f"ndots:{dots} {name}: expected {expected}, observed {seen}")
    print(f"ndots:{dots} {name}: {' -> '.join(seen)}")


def main():
    with tempfile.TemporaryDirectory(prefix="dns-search-") as temp:
        root = Path(temp)
        source = root / "query.c"
        binary = root / "query"
        source.write_text(SOURCE, encoding="utf-8")
        subprocess.run(["cc", "-Wall", "-Wextra", str(source), "-o", str(binary),
                        "-lresolv"], check=True, timeout=20)
        trial(binary, 5, "web.test", ["web.test.dev.lab.test", "web.test.lab.test", "web.test"])
        trial(binary, 1, "web.test", ["web.test"])
        trial(binary, 5, "web.test.", ["web.test"])
        trial(binary, 5, "api", ["api.dev.lab.test", "api.lab.test"])
        trial(binary, 1, "api.lab", ["api.lab", "api.lab.dev.lab.test",
                                    "api.lab.lab.test"])
    print("5 query-order controls passed.")


if __name__ == "__main__":
    main()
