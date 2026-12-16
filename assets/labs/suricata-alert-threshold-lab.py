#!/usr/bin/env python3
"""Write an offline ICMP PCAP and check alert counts from separate Suricata replays."""

import argparse
from collections import Counter
import ipaddress
import json
from pathlib import Path
import struct


SOURCE_A = "192.0.2.10"
SOURCE_B = "192.0.2.20"
DESTINATION = "198.51.100.8"
SID = 9900010
SCHEDULE = (
    (0, SOURCE_A), (1, SOURCE_A), (2, SOURCE_A),
    (3, SOURCE_B), (4, SOURCE_B), (70, SOURCE_A), (71, SOURCE_A),
)
EXPECTED = {
    "baseline": (1, {SOURCE_A: 5, SOURCE_B: 2}),
    "limited": (2, {SOURCE_A: 2, SOURCE_B: 1}),
    "suppressed": (1, {SOURCE_B: 2}),
}


def checksum(message):
    if len(message) % 2:
        message += b"\0"
    total = sum(word for word, in struct.iter_unpack("!H", message))
    while total > 0xffff:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def frame(source, sequence):
    payload = b"offline threshold control"
    echo = struct.pack("!BBHHH", 8, 0, 0, 0x3d1, sequence) + payload
    echo = echo[:2] + struct.pack("!H", checksum(echo)) + echo[4:]
    src = ipaddress.IPv4Address(source).packed
    dst = ipaddress.IPv4Address(DESTINATION).packed
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(echo),
                     sequence, 0, 64, 1, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    ethernet = bytes.fromhex("020000000008 020000000001 0800")
    return ethernet + ip + echo


def write_lab(folder):
    folder.mkdir()
    with (folder / "traffic.pcap").open("xb") as capture:
        capture.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for sequence, (offset, source) in enumerate(SCHEDULE, start=1):
            packet = frame(source, sequence)
            capture.write(struct.pack("<IIII", 1_797_408_000 + offset, 0,
                                      len(packet), len(packet)))
            capture.write(packet)

    header = f'alert icmp any any -> {DESTINATION} any '
    match = 'msg:"Offline ICMP echo control"; itype:8; icode:0;'
    limit = 'threshold: type limit, track by_src, count 1, seconds 60;'
    files = {
        "baseline.rules": f"{header}({match} sid:{SID}; rev:1;)\n",
        "limited.rules": f"{header}({match} {limit} sid:{SID}; rev:2;)\n",
        "empty.config": "# No global threshold entries for this control.\n",
        "suppress.config": f"suppress gen_id 1, sig_id {SID}, track by_src, ip {SOURCE_A}\n",
    }
    for name, contents in files.items():
        (folder / name).write_text(contents, encoding="utf-8")
    print(f"Wrote {len(SCHEDULE)} frames and replay inputs in {folder}")


def check_replays(folder):
    failed = False
    for mode, (revision, expected) in EXPECTED.items():
        counts = Counter()
        with (folder / mode / "eve.json").open(encoding="utf-8") as log:
            for line_number, line in enumerate(log, start=1):
                if not line.strip():
                    continue
                event = json.loads(line)
                if event.get("event_type") != "alert":
                    continue
                alert = event.get("alert", {})
                if alert.get("signature_id") != SID:
                    continue
                if (alert.get("gid") != 1 or alert.get("rev") != revision
                        or event.get("dest_ip") != DESTINATION
                        or event.get("proto") != "ICMP"):
                    print(f"FAIL {mode} line {line_number}: unexpected alert metadata")
                    failed = True
                counts[event.get("src_ip", "(missing)")] += 1
        if counts != Counter(expected):
            print(f"FAIL {mode}: expected {expected}; got {dict(counts)}")
            failed = True
        else:
            print(f"{mode}: {sum(counts.values())} alerts, {dict(counts)}")
    if not failed:
        print("PASS all three EVE comparisons")
    return int(failed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--output", type=Path, default=Path("threshold-lab"))
    target.add_argument("--check", type=Path, metavar="REPLAY_DIRECTORY")
    args = parser.parse_args()
    try:
        if args.check is not None:
            return check_replays(args.check)
        write_lab(args.output)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
