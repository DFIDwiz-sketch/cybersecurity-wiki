"""Compare fictional cgroup v2 I/O snapshots for a stable device and cgroup."""
from dataclasses import dataclass
import re


KEYS = ("rbytes", "wbytes", "rios", "wios", "dbytes", "dios")


@dataclass(frozen=True)
class Snapshot:
    identity: str
    seconds: int
    io_stat: str
    psi_some_us: int | None = None


def device_row(snapshot: Snapshot, device: str) -> dict[str, int] | None:
    lines = [parts[1:] for line in snapshot.io_stat.splitlines()
             if (parts := line.split()) and parts[0] == device]
    if not lines:
        return None
    if len(lines) != 1 or not re.fullmatch(r"[0-9]+:[0-9]+", device):
        raise ValueError("expected one valid major:minor row")
    result = {}
    for field in lines[0]:
        key, value = field.split("=", 1)
        if key in KEYS:
            if key in result or not value.isascii() or not value.isdecimal():
                raise ValueError(f"invalid or duplicate counter: {key}")
            result[key] = int(value)
    return result


def compare(start: Snapshot, end: Snapshot, device: str) -> str:
    if start.identity != end.identity:
        return "identity-changed"
    seconds = end.seconds - start.seconds
    if seconds <= 0:
        return "invalid-interval"
    before = device_row(start, device)
    after = device_row(end, device)
    if before is None or after is None:
        return "device-row-missing"
    if any(key not in before or key not in after for key in KEYS):
        return "counter-missing"
    delta = {key: after[key] - before[key] for key in KEYS}
    if any(value < 0 for value in delta.values()):
        return "counter-decreased"
    if start.psi_some_us is None or end.psi_some_us is None:
        pressure = "unknown"
    else:
        stalled = end.psi_some_us - start.psi_some_us
        if not 0 <= stalled <= seconds * 1_000_000:
            return "pressure-interval-invalid"
        pressure = f"{100 * stalled / (seconds * 1_000_000):.1f}%"
    return (f"read={delta['rbytes'] / seconds:.0f}B/s,{delta['rios'] / seconds:.1f}ops/s "
            f"write={delta['wbytes'] / seconds:.0f}B/s,{delta['wios'] / seconds:.1f}ops/s "
            f"discard={delta['dbytes']}B,{delta['dios']}ops psi_some={pressure}")


def main() -> int:
    first = "8:16 rbytes=262144 wbytes=524288 rios=96 wios=80 dbytes=0 dios=0"
    later = "8:16 wios=176 dbytes=0 rbytes=786432 dios=0 rios=160 wbytes=1310720"
    first_snapshot = Snapshot("fictional-service-boot-A-group-1", 0, first, 10_000)
    identity = first_snapshot.identity
    expected = "read=65536B/s,8.0ops/s write=98304B/s,12.0ops/s discard=0B,0ops"
    cases = [
        ("same-volume-low-pressure", Snapshot(identity, 8, later, 50_000), expected + " psi_some=0.5%"),
        ("same-volume-high-pressure", Snapshot(identity, 8, later, 1_610_000), expected + " psi_some=20.0%"),
        ("no-pressure-capture", Snapshot(identity, 8, later), expected + " psi_some=unknown"),
        ("discard-only", Snapshot(identity, 8, first.replace("dbytes=0 dios=0", "dbytes=8192 dios=2"), 10_000),
         "read=0B/s,0.0ops/s write=0B/s,0.0ops/s discard=8192B,2ops psi_some=0.0%"),
        ("group-recreated", Snapshot("fictional-service-boot-A-group-2", 8, later), "identity-changed"),
        ("device-missing", Snapshot(identity, 8, later.replace("8:16", "8:32")), "device-row-missing"),
        ("field-missing", Snapshot(identity, 8, later.replace("rios=160 ", "")), "counter-missing"),
        ("counter-decreased", Snapshot(identity, 8, later.replace("rios=160", "rios=32")), "counter-decreased"),
        ("nonpositive-interval", Snapshot(identity, 0, later), "invalid-interval"),
        ("pressure-decreased", Snapshot(identity, 8, later, 5_000), "pressure-interval-invalid"),
    ]
    passed = 0
    for label, end, expectation in cases:
        actual = compare(first_snapshot, end, "8:16")
        print(f"{label:27} {actual}")
        if actual == expectation:
            passed += 1
        else:
            print(f"  expected: {expectation}")
    print(f"{passed}/{len(cases)} synthetic cases matched")
    return int(passed != len(cases))


if __name__ == "__main__":
    raise SystemExit(main())
