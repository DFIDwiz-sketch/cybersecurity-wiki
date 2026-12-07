#!/usr/bin/env python3
"""Replay synthetic watch evidence. This program does not contact Kubernetes."""
from dataclasses import dataclass


@dataclass
class Review:
    checkpoint: str = ""
    stream_open: bool = False
    history_gap: bool = False

    def observe(self, kind, value=""):
        if kind == "LIST":
            self.checkpoint = value
            self.stream_open = False
            return "snapshot-established"
        if kind == "OPEN":
            self.stream_open = bool(self.checkpoint and value == self.checkpoint)
            return "stream-open" if self.stream_open else "resume-unverified"
        if kind == "CLOSE":
            self.stream_open = False
            return "resume-from-checkpoint" if self.checkpoint else "need-baseline"
        if kind == "GONE":
            self.stream_open = False
            self.checkpoint = ""
            self.history_gap = True
            return "relist-required"
        if kind == "DENIED":
            self.stream_open = False
            return "verify-authorization"
        if kind in {"APPLIED", "BOOKMARK"}:
            if not self.stream_open:
                return "stream-unverified"
            self.checkpoint = value
            return "object-applied" if kind == "APPLIED" else "checkpoint-only"
        raise ValueError(f"Unknown observation: {kind}")


def run():
    baseline = ("LIST", "501")
    open_stream = ("OPEN", "501")
    changed = ("APPLIED", "508")
    saved = ("BOOKMARK", "520")
    closed = ("CLOSE",)
    gone = ("GONE",)
    recovered = ("LIST", "560")
    cases = [
        ("normal-change", [baseline, open_stream, changed],
         ("object-applied", "508", True, False)),
        ("progress-only", [baseline, open_stream, saved],
         ("checkpoint-only", "520", True, False)),
        ("ordinary-close", [baseline, open_stream, changed, closed],
         ("resume-from-checkpoint", "508", False, False)),
        ("resume-confirmed", [baseline, open_stream, saved, closed, ("OPEN", "520")],
         ("stream-open", "520", True, False)),
        ("resume-unverified", [baseline, open_stream, saved, closed, ("OPEN", "521")],
         ("resume-unverified", "520", False, False)),
        ("history-unavailable", [baseline, open_stream, changed, closed, gone],
         ("relist-required", "", False, True)),
        ("new-baseline-old-gap", [baseline, open_stream, closed, gone, recovered, ("OPEN", "560")],
         ("stream-open", "560", True, True)),
        ("access-denied", [baseline, ("DENIED",)],
         ("verify-authorization", "501", False, False)),
    ]
    for name, sequence, expected in cases:
        review = Review()
        for record in sequence:
            result = review.observe(*record)
        observed = (result, review.checkpoint, review.stream_open, review.history_gap)
        if observed != expected:
            raise SystemExit(f"{name}: expected {expected}, got {observed}")
        print(f"{name}: {result}, checkpoint={review.checkpoint or '-'}, "
              f"stream_open={review.stream_open}, history_gap={review.history_gap}")


if __name__ == "__main__":
    run()
