#!/usr/bin/env python3
"""Review fictional WER evidence. No event log, registry, dump or network access."""

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Process:
    host: str
    boot: str
    pid: int
    started: str
    image: str


@dataclass(frozen=True)
class Crash:
    process: Process
    report_id: str
    bucket: str


@dataclass(frozen=True)
class Report:
    host: str
    report_id: str
    category: str
    bucket: str


def scope(process: Process, crash: Crash | None, report: Report | None) -> str:
    if crash is None:
        return "report only" if report else "no crash evidence in input"
    if process != crash.process:
        return "crash belongs to another instance"
    if report is None:
        return "instance crash; report not observed"
    if report.host != process.host or not crash.report_id or crash.report_id != report.report_id:
        return "instance crash; report link unresolved"
    if report.category != "APPCRASH":
        return "instance crash; review report category"
    return "instance crash and linked report"


def main() -> None:
    process = Process("LAB-WS01", "boot-A", 4196, "09:10:00Z", r"C:\Training\SampleViewer.exe")
    crash = Crash(process, "report-A", "bucket-demo")
    report = Report(process.host, crash.report_id, "APPCRASH", crash.bucket)
    cases = [
        ("linked", process, crash, report, "instance crash and linked report"),
        ("pid reuse", replace(process, started="09:12:00Z"), crash, report,
         "crash belongs to another instance"),
        ("new boot", replace(process, boot="boot-B"), crash, report,
         "crash belongs to another instance"),
        ("other executable", replace(process, image=r"C:\Other\SampleViewer.exe"), crash, report,
         "crash belongs to another instance"),
        ("missing report", process, crash, None, "instance crash; report not observed"),
        ("same bucket, different report", process, crash, replace(report, report_id="report-B"),
         "instance crash; report link unresolved"),
        ("same ID, different host", process, crash, replace(report, host="LAB-WS02"),
         "instance crash; report link unresolved"),
        ("missing report ID", process, replace(crash, report_id=""), replace(report, report_id=""),
         "instance crash; report link unresolved"),
        ("hang category", process, crash, replace(report, category="AppHangB1"),
         "instance crash; review report category"),
        ("report without crash record", process, None, report, "report only"),
        ("exit without crash evidence", process, None, None, "no crash evidence in input"),
    ]
    for name, instance, crash_record, report_record, expected in cases:
        actual = scope(instance, crash_record, report_record)
        if actual != expected:
            raise SystemExit(f"FAIL {name}: {actual!r} != {expected!r}")
        print(f"PASS {name}: {actual}")


if __name__ == "__main__":
    main()
