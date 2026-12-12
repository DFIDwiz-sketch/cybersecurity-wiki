"""Offline triage model for selected TUF checks (Python 3.10+)."""

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from hashlib import sha256
import json


@dataclass(frozen=True)
class Timestamp:
    version: int
    snapshot_version: int
    expires: datetime
    signature_ok: bool = True
    snapshot_sha256: str | None = None


@dataclass(frozen=True)
class Snapshot:
    raw: bytes
    signature_ok: bool = True


def snapshot_bytes(version, targets_version, expires):
    return json.dumps(
        {"version": version, "meta": {"targets.json": {"version": targets_version}},
         "expires": expires.isoformat()},
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")


def review(start, trusted_stamp, trusted_targets_version, candidate, snapshot):
    # Trust-root, schema and download-size checks are outside this fixture.
    if not candidate.signature_ok:
        return "timestamp-signature-unconfirmed"
    if candidate.version < trusted_stamp.version:
        return "timestamp-version-decreased"
    if candidate.version == trusted_stamp.version:
        return "timestamp-unchanged"
    if candidate.snapshot_version < trusted_stamp.snapshot_version:
        return "snapshot-reference-decreased"
    if candidate.expires <= start:
        return "timestamp-expired"
    if snapshot is None:
        return "snapshot-unavailable"
    if candidate.snapshot_sha256 is not None:
        if sha256(snapshot.raw).hexdigest() != candidate.snapshot_sha256:
            return "snapshot-digest-mismatch"
    if not snapshot.signature_ok:
        return "snapshot-signature-unconfirmed"
    data = json.loads(snapshot.raw)
    if data["version"] != candidate.snapshot_version:
        return "snapshot-version-mismatch"
    if data["meta"]["targets.json"]["version"] < trusted_targets_version:
        return "targets-reference-decreased"
    if datetime.fromisoformat(data["expires"]) <= start:
        return "snapshot-expired"
    return "timestamp-and-snapshot-checked"


def main():
    start = datetime(2026, 12, 13, 0, 0, tzinfo=timezone.utc)
    end = datetime(2026, 12, 14, 0, 0, tzinfo=timezone.utc)
    trusted = Timestamp(41, 18, end)
    current = Snapshot(snapshot_bytes(19, 10, end))
    stamp = Timestamp(42, 19, end, snapshot_sha256=sha256(current.raw).hexdigest())
    version_only = replace(stamp, snapshot_sha256=None)
    cases = [
        ("matching chain", stamp, current, "timestamp-and-snapshot-checked"),
        ("version-only reference", version_only, current, "timestamp-and-snapshot-checked"),
        ("timestamp signature negative", replace(stamp, signature_ok=False), current, "timestamp-signature-unconfirmed"),
        ("timestamp older than stored", replace(stamp, version=40), current, "timestamp-version-decreased"),
        ("timestamp equals stored", replace(stamp, version=41), None, "timestamp-unchanged"),
        ("snapshot reference decreased", replace(stamp, snapshot_version=17), current, "snapshot-reference-decreased"),
        ("timestamp expires at start", replace(stamp, expires=start), current, "timestamp-expired"),
        ("no snapshot obtained", stamp, None, "snapshot-unavailable"),
        ("snapshot exact bytes differ", stamp, replace(current, raw=current.raw + b" "), "snapshot-digest-mismatch"),
        ("snapshot signature negative", stamp, replace(current, signature_ok=False), "snapshot-signature-unconfirmed"),
        ("version-only reference does not match", version_only, Snapshot(snapshot_bytes(18, 10, end)), "snapshot-version-mismatch"),
        ("targets reference decreased", version_only, Snapshot(snapshot_bytes(19, 8, end)), "targets-reference-decreased"),
        ("snapshot expired at start", version_only, Snapshot(snapshot_bytes(19, 10, start)), "snapshot-expired"),
    ]
    passed = 0
    for label, candidate, snapshot, expected in cases:
        actual = review(start, trusted, 9, candidate, snapshot)
        if actual == expected:
            passed += 1
            print(f"PASS {label}: {actual}")
        else:
            print(f"FAIL {label}: expected {expected}, observed {actual}")
    print(f"{passed}/{len(cases)} fictional cases matched.")
    return int(passed != len(cases))


if __name__ == "__main__":
    raise SystemExit(main())
