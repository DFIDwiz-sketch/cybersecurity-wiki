"""Classify synthetic evidence for a scheduled detection on a shared clock."""

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Event:
    event_time: int
    index_time: int


@dataclass(frozen=True)
class Run:
    scheduler: str
    window: tuple[int, int] = (0, 300)
    dispatched: int = 340
    completed: int = 355
    complete: bool = True
    result_count: int = 0
    trigger: bool | None = None
    throttled: bool | None = None
    action: str | None = None
    receipt: bool = False


def classify(run: Run, event: Event | None = None) -> str:
    if run.scheduler == "missing":
        return "schedule-evidence-missing"
    if run.scheduler == "skipped":
        return "scheduled-run-skipped"
    if not run.complete:
        return "job-incomplete"
    if event is not None:
        start, end = run.window
        if not start <= event.event_time < end:
            return "outside-event-window"
        if event.index_time > run.completed:
            return "indexed-after-completion"
        if run.dispatched <= event.index_time <= run.completed and run.result_count == 0:
            return "visibility-during-run-uncertain"
    if run.result_count == 0:
        return "event-unaccounted-for" if event is not None else "job-complete-zero-results"
    if run.trigger is False:
        return "trigger-not-met"
    if run.throttled is True:
        return "alert-throttled"
    if run.action == "failed":
        return "action-failed"
    return "delivery-confirmed" if run.receipt else "delivery-unconfirmed"


def main() -> None:
    # Seconds since 10:00:00 UTC in one fictional time zone-normalized run.
    empty = Run("dispatched")
    match = replace(empty, result_count=1, trigger=True, throttled=False)
    known = Event(event_time=290, index_time=298)
    cases = [
        ("no scheduler record in collected data", Run("missing"), None, "schedule-evidence-missing"),
        ("explicit skip", Run("skipped"), known, "scheduled-run-skipped"),
        ("dispatched with incomplete peer coverage", replace(empty, complete=False), None,
         "job-incomplete"),
        ("completed without results or known event", empty, None, "job-complete-zero-results"),
        ("event exactly at upper bound", empty, Event(300, 310), "outside-event-window"),
        ("event indexed after completion", empty, Event(290, 375), "indexed-after-completion"),
        ("event indexed during execution", empty, Event(290, 346), "visibility-during-run-uncertain"),
        ("known early event, no matching result", empty, known, "event-unaccounted-for"),
        ("results below trigger", replace(match, trigger=False), known, "trigger-not-met"),
        ("trigger met and throttled", replace(match, throttled=True), known, "alert-throttled"),
        ("action fails after trigger", replace(match, action="failed"), known, "action-failed"),
        ("destination confirms receipt", replace(match, action="success", receipt=True), known,
         "delivery-confirmed"),
    ]
    for label, job, event, expected in cases:
        actual = classify(job, event)
        if actual != expected:
            raise SystemExit(f"{label}: got {actual!r}, expected {expected!r}")
        print(f"{label}: {actual}")
    print(f"{len(cases)}/{len(cases)} cases passed")


if __name__ == "__main__":
    main()
