"""Classify synthetic Zeek interval evidence without collecting network traffic."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Capture:
    sensor: str
    peer: str
    end: int
    duration: int
    gaps: int
    acks: int


@dataclass(frozen=True)
class Stats:
    sensor: str
    peer: str
    start: int
    end: int
    drops: int | None


def covered_drops(capture, stats):
    """Total a complete set of distinct, contained five-minute reports."""
    start = capture.end - capture.duration
    if capture.duration <= 0 or capture.duration % 300:
        return None
    matching = sorted(
        (
            row for row in stats
            if (row.sensor, row.peer) == (capture.sensor, capture.peer)
            and start <= row.start < row.end <= capture.end
        ),
        key=lambda row: row.start,
    )
    cursor = start
    total = 0
    for row in matching:
        if row.start != cursor or row.end - row.start != 300 or row.drops is None:
            return None
        cursor = row.end
        total += row.drops
    return total if cursor == capture.end else None


def assess(capture, stats):
    if capture is None:
        return "missing_report", None

    drops = covered_drops(capture, stats)
    if capture.acks == 0:
        return "zero_acks", drops
    if capture.acks < 100:
        return "small_sample", drops
    if capture.gaps == 0:
        return "no_gaps", drops
    return ("corroborated" if drops else "gaps"), drops


def main():
    # Times are synthetic seconds relative to 12:00 UTC.
    capture = Capture("edge-a", "worker-1", 900, 900, 24, 1200)
    first = Stats("edge-a", "worker-1", 0, 300, 0)
    middle = Stats("edge-a", "worker-1", 300, 600, 37)
    last = Stats("edge-a", "worker-1", 600, 900, 0)
    other_sensor = Stats("edge-b", "worker-1", 300, 600, 999)
    partial = Stats("edge-a", "worker-1", 780, 1080, 50)
    zero_middle = Stats("edge-a", "worker-1", 300, 600, 0)
    null_middle = Stats("edge-a", "worker-1", 300, 600, None)

    cases = [
        ("normal alignment", capture, [first, middle, last, other_sensor, partial],
         ("corroborated", 37)),
        ("gap with zero drops", capture, [first, zero_middle, last], ("gaps", 0)),
        ("gap with missing counter", capture, [first, null_middle, last], ("gaps", None)),
        ("small ACK sample", Capture("edge-a", "worker-1", 900, 900, 1, 5),
         [], ("small_sample", None)),
        ("zero ACKs after startup", Capture("edge-a", "worker-1", 60, 60, 0, 0),
         [], ("zero_acks", None)),
        ("absent capture report", None, [first, middle, last], ("missing_report", None)),
        ("normal traffic, no gaps", Capture("edge-a", "worker-1", 900, 900, 0, 1200),
         [first, zero_middle, last], ("no_gaps", 0)),
    ]

    for label, row, stats, expected in cases:
        status, drops = assess(row, stats)
        if (status, drops) != expected:
            raise SystemExit(f"{label}: got {(status, drops)}, expected {expected}")
        shown_drops = "unknown" if drops is None else str(drops)
        print(f"{label}: {status} | reported_drops={shown_drops}")
    print(f"{len(cases)}/{len(cases)} cases passed")


if __name__ == "__main__":
    main()
