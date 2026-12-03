#!/usr/bin/env python3
"""Write and inspect three tiny synthetic classic PCAP files. Sends no packets."""

import argparse
from pathlib import Path
import socket
import struct


FILE_HEADER = struct.Struct("<IHHIIII")
RECORD = struct.Struct("<IIII")
MAGIC = 0xA1B2C3D4
ETHERNET = 1


def checksum(data):
    words = struct.unpack(f"!{len(data) // 2}H", data)
    total = sum(words)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def packet(payload_size, identifier):
    ethernet = bytes.fromhex("0200000000020200000000010800")
    payload = b"L" * payload_size
    udp_length = 8 + len(payload)
    src = socket.inet_aton("192.0.2.10")
    dst = socket.inet_aton("192.0.2.20")
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + udp_length, identifier,
                     0, 64, 17, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    udp = struct.pack("!HHHH", 40000, 45000, udp_length, 0)
    return ethernet + ip + udp + payload


def make_capture(snaplen):
    data = bytearray(FILE_HEADER.pack(MAGIC, 2, 4, 0, 0, snaplen, ETHERNET))
    for second, frame in enumerate((packet(18, 1), packet(86, 2))):
        retained = frame[:snaplen]
        data.extend(RECORD.pack(1700000000 + second, 0, len(retained), len(frame)))
        data.extend(retained)
    return bytes(data)


def inspect_fixture(data):
    magic, major, minor, _, _, snaplen, link_type = FILE_HEADER.unpack_from(data)
    if (magic, major, minor, link_type) != (MAGIC, 2, 4, ETHERNET):
        raise ValueError("unexpected fixture format")
    sizes = []
    cursor = FILE_HEADER.size
    while cursor < len(data):
        if cursor + RECORD.size > len(data):
            raise ValueError("incomplete record header")
        _, _, captured, original = RECORD.unpack_from(data, cursor)
        cursor += RECORD.size
        if captured > original or captured > snaplen:
            raise ValueError("inconsistent fixture lengths")
        if cursor + captured > len(data):
            raise ValueError("incomplete record data")
        sizes.append((captured, original))
        cursor += captured
    return sizes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", nargs="?", type=Path, default=Path("pcap-snaplen-lab"))
    out = parser.parse_args().output
    out.mkdir()
    full = make_capture(65535)
    clipped = make_capture(64)
    broken = clipped[:-7]
    examples = [
        ("full.pcap", full, [(60, 60), (128, 128)]),
        ("snaplen-64.pcap", clipped, [(60, 60), (64, 128)]),
    ]
    for name, data, expected in examples:
        path = out / name
        path.write_bytes(data)
        observed = inspect_fixture(path.read_bytes())
        if observed != expected:
            raise AssertionError(f"{name}: {observed!r} != {expected!r}")
        print(f"{name}: captured/original = {observed}")
    path = out / "incomplete-file.pcap"
    path.write_bytes(broken)
    try:
        inspect_fixture(path.read_bytes())
    except ValueError as error:
        if str(error) != "incomplete record data":
            raise
        print(f"{path.name}: {error}")
    else:
        raise AssertionError("Incomplete fixture was accepted")
    print("3 PCAP controls passed")


if __name__ == "__main__":
    main()
