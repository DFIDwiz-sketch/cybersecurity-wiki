"""Interpret direct propagation relationships in synthetic Linux mountinfo snapshots."""

import argparse
from dataclasses import dataclass
from pathlib import Path

PROPAGATION_TAGS = frozenset({"shared", "master", "propagate_from", "unbindable"})


@dataclass(frozen=True)
class Mount:
    target: str
    tags: dict[str, str]


def parse_row(line: str) -> Mount:
    prefix, separator, suffix = line.partition(" - ")
    fields = prefix.split(" ")
    if not separator or len(fields) < 6 or len(suffix.split(" ")) < 3:
        raise ValueError("incomplete mountinfo row or missing standalone separator")
    tags = {}
    for field in fields[6:]:
        name, _, value = field.partition(":")
        tags[name] = value
    return Mount(fields[4], tags)


def relation(source: Mount | None, target: Mount | None, comparable: bool = True) -> str:
    if not comparable:
        return "incomparable-snapshots"
    if source is None or target is None:
        return "parent-unobserved"
    if any(set(row.tags) - PROPAGATION_TAGS for row in (source, target)):
        return "unfamiliar-optional-field"

    origin = source.tags.get("shared")
    if "unbindable" in source.tags or "unbindable" in target.tags:
        return "unbindable-boundary"
    if not source.tags or not target.tags:
        return "private-boundary"
    if origin and origin == target.tags.get("shared"):
        return "shared-peer"
    if origin and origin == target.tags.get("master"):
        return "direct-downstream"
    if origin and origin == target.tags.get("propagate_from"):
        return "dominant-group-hint"
    return "no-direct-link"


def sample(target: str, tags: str = "") -> Mount:
    optional = f" {tags}" if tags else ""
    return parse_row(f"401 88 0:54 / {target} rw{optional} - tmpfs tmpfs rw")


def offline_cases() -> None:
    sender = sample("/srv/data", "shared:31")
    peer = sample("/bridge/data", "shared:31")
    receiver = sample("/app/data", "master:31")
    relay = sample("/relay/data", "shared:45 master:31")
    cases = [
        ("same peer group", sender, peer, True, "shared-peer"),
        ("direct receiver", sender, receiver, True, "direct-downstream"),
        ("reverse direction", receiver, sender, True, "no-direct-link"),
        ("shared-and-slave ingress", sender, relay, True, "direct-downstream"),
        ("shared-and-slave peer", relay, sample("/cache", "shared:45 master:31"), True, "shared-peer"),
        ("private target", sender, sample("/private"), True, "private-boundary"),
        ("unbindable target", sender, sample("/isolated", "unbindable"), True, "unbindable-boundary"),
        ("dominant hint alone", sender, sample("/sandbox", "master:55 propagate_from:31"), True,
         "dominant-group-hint"),
        ("unknown optional field", sender, sample("/future", "newflag:8"), True,
         "unfamiliar-optional-field"),
        ("not a time-aligned same-boot sample", sender, peer, False, "incomparable-snapshots"),
        ("hidden parent", sender, None, True, "parent-unobserved"),
    ]
    for label, source, target, comparable, expected in cases:
        actual = relation(source, target, comparable)
        if actual != expected:
            raise SystemExit(f"{label}: got {actual!r}, expected {expected!r}")
        print(f"{label}: {actual}")
    print(f"{len(cases)}/{len(cases)} cases passed")


def report_self() -> None:
    mountinfo = Path("/proc/self/mountinfo")
    with mountinfo.open(encoding="utf-8", errors="surrogateescape") as source:
        mounts = [parse_row(line) for line in source]
    if not mounts:
        raise ValueError("procfs returned no mountinfo rows")
    print(f"Read-only procfs check: {len(mounts)} mount rows parsed")
    for tag in sorted(PROPAGATION_TAGS):
        print(f"  {tag}: {sum(tag in mount.tags for mount in mounts)}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self", action="store_true", help="also summarize this process's procfs mount rows")
    args = parser.parse_args()
    offline_cases()
    if args.self:
        try:
            report_self()
        except (OSError, ValueError) as error:
            parser.exit(1, f"procfs check unavailable: {error}\n")


if __name__ == "__main__":
    main()
