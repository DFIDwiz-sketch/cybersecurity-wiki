#!/usr/bin/env python3
"""Build and verify synthetic UDP frames offline. Never opens a socket."""
import argparse
import struct
from ipaddress import ip_address
from pathlib import Path


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(word for (word,) in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def pseudo_header(source, destination, length):
    if len(source) == 4:
        suffix = struct.pack("!BBH", 0, 17, length)
    else:
        suffix = struct.pack("!I3xB", length, 17)
    return source + destination + suffix


def frame(version, mode="complete"):
    if version == 4:
        source = ip_address("192.0.2.10").packed
        destination = ip_address("198.51.100.20").packed
    else:
        source = ip_address("2001:db8::10").packed
        destination = ip_address("2001:db8::20").packed
    payload = b"lab"
    length = 8 + len(payload)
    pseudo = pseudo_header(source, destination, length)
    udp = struct.pack("!HHHH", 39000, 39001, length, 0)
    value = checksum(pseudo + udp + payload) or 0xFFFF
    if mode == "zero":
        value = 0
    elif mode == "partial":
        value = (~checksum(pseudo)) & 0xFFFF
    elif mode == "changed":
        payload = b"Lab"

    udp = udp[:6] + struct.pack("!H", value) + payload
    mac = bytes.fromhex("020000000020020000000010")
    if version == 4:
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + length, 1, 0, 64, 17, 0,
                         source, destination)
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        return mac + b"\x08\x00" + ip + udp
    ip = struct.pack("!IHBB16s16s", 6 << 28, length, 17, 64, source, destination)
    return mac + b"\x86\xdd" + ip + udp


def review(data):
    ether_type = data[12:14]
    if ether_type == b"\x08\x00":
        ip = data[14:34]
        if len(ip) < 20 or ip[0] != 0x45 or ip[9] != 17 or int.from_bytes(ip[6:8], "big") & 0x3FFF:
            return "unsupported-ipv4", None
        source, destination = ip[12:16], ip[16:20]
        size = int.from_bytes(ip[2:4], "big") - 20
        start = 34
    elif ether_type == b"\x86\xdd":
        ip = data[14:54]
        if len(ip) < 40 or ip[0] >> 4 != 6 or ip[6] != 17:
            return "unsupported-ipv6", None
        source, destination = ip[8:24], ip[24:40]
        size = int.from_bytes(ip[4:6], "big")
        start = 54
    else:
        return "unsupported-ethertype", None

    if size < 8:
        return "invalid-length", None
    if len(data) < start + size:
        return "incomplete-bytes", None

    udp = data[start:start + size]
    length, value = struct.unpack("!HH", udp[4:8])
    if length != size:
        return "invalid-length", value
    if value == 0:
        state = "ipv4-omitted" if len(source) == 4 else "ipv6-zero-outside-default"
        return state, value
    pseudo = pseudo_header(source, destination, length)
    if checksum(pseudo + udp) == 0:
        return "complete-checksum-valid", value
    if value == (~checksum(pseudo)) & 0xFFFF:
        return "pseudo-header-only-match", value
    return "complete-checksum-mismatch", value


def write_pcap(path, cases):
    with path.open("xb") as output:
        output.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, (_, data, original_length, _) in enumerate(cases, 1):
            output.write(struct.pack("<IIII", 0, i, len(data), original_length))
            output.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-pcap", type=Path, metavar="NEW_FILE",
                        help="save the synthetic frames; the file must not already exist")
    args = parser.parse_args()

    if checksum(bytes.fromhex("0001f203f4f5f6f7")) != 0x220D:
        raise SystemExit("RFC 1071 checksum control failed")

    ipv4 = frame(4)
    ipv6 = frame(6)
    cases = [
        ("ipv4-valid", ipv4, len(ipv4), "complete-checksum-valid"),
        ("ipv4-byte-changed", frame(4, "changed"), len(ipv4), "complete-checksum-mismatch"),
        ("ipv4-omitted", frame(4, "zero"), len(ipv4), "ipv4-omitted"),
        ("ipv6-valid", ipv6, len(ipv6), "complete-checksum-valid"),
        ("ipv6-zero", frame(6, "zero"), len(ipv6), "ipv6-zero-outside-default"),
        ("ipv4-truncated", ipv4[:-2], len(ipv4), "incomplete-bytes"),
        ("ipv4-pseudo-only", frame(4, "partial"), len(ipv4), "pseudo-header-only-match"),
    ]
    for label, data, original_length, expected in cases:
        result, value = review(data)
        if result != expected:
            raise SystemExit(f"{label}: expected {expected}; got {result}")
        displayed = hex(value) if value is not None else "-"
        print(f"{label}: {result}, checksum={displayed}, capture={len(data)}/{original_length}")

    if args.write_pcap:
        try:
            write_pcap(args.write_pcap, cases)
        except FileExistsError:
            parser.error("PCAP already exists. Choose a new filename.")


if __name__ == "__main__":
    main()
