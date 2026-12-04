#!/usr/bin/env python3
"""Extract recipient claims from a top-level ASCII-format DSN for offline review."""

from argparse import ArgumentParser
from email import policy
from email.parser import BytesParser
import json
from pathlib import Path
import re

LIMIT = 1024 * 1024
ACTION_MEANING = {
    "delivered": "delivery reported; no read receipt",
    "delayed": "retry expected by this reporting MTA",
    "failed": "this reporting MTA stopped retrying",
    "relayed": "handed onward; final success is unknown",
    "expanded": "expanded to other recipients; outcome is not terminal",
}
STATUS = re.compile(r"[245]\.(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2})(?:\s*\([^()\r\n]*\))?")


def field(block, name, required=False):
    values = block.get_all(name, [])
    if not values and not required:
        return None
    if len(values) != 1 or not str(values[0]).strip():
        raise ValueError(f"{name}: expected one nonempty field")
    return str(values[0]).strip()


def review(raw):
    if len(raw) > LIMIT or not raw.isascii():
        raise ValueError("training parser accepts only ASCII files up to 1 MiB")
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    if (msg.get_content_type() != "multipart/report"
            or str(msg.get_param("report-type", failobj="")).casefold() != "delivery-status"
            or msg.defects):
        raise ValueError("expected a top-level multipart/report with report-type=delivery-status")
    parts = list(msg.iter_parts())
    if len(parts) not in (2, 3) or parts[1].get_content_type() != "message/delivery-status":
        raise ValueError("expected message/delivery-status as the second report part")
    blocks = parts[1].get_payload()
    if not isinstance(blocks, list) or len(blocks) < 2 or parts[1].defects:
        raise ValueError("missing or malformed per-message and per-recipient blocks")

    report = {
        "reporting_mta": field(blocks[0], "Reporting-MTA", required=True),
        "original_envelope_id": field(blocks[0], "Original-Envelope-Id"),
        "recipients": [],
    }
    for block in blocks[1:]:
        action = field(block, "Action", required=True).lower()
        status = field(block, "Status", required=True)
        if block.defects or action not in ACTION_MEANING or not STATUS.fullmatch(status):
            raise ValueError("malformed recipient block, action or status")
        report["recipients"].append({
            "original_recipient": field(block, "Original-Recipient"),
            "final_recipient": field(block, "Final-Recipient", required=True),
            "action": action,
            "status": status,
            "meaning": ACTION_MEANING[action],
            "remote_mta": field(block, "Remote-MTA"),
            "diagnostic": field(block, "Diagnostic-Code"),
            "retry_until": field(block, "Will-Retry-Until"),
        })
    return report


def self_test(raw, report):
    rows = report["recipients"]
    controls = {
        "one result per recipient": [r["action"] for r in rows] == ["delivered", "delayed", "failed"],
        "envelope identifier retained": report["original_envelope_id"] == "training-tx-42",
        "rewritten address retained separately": rows[1]["original_recipient"] != rows[1]["final_recipient"],
        "folded diagnostic parsed": "temporary mailbox issue" in rows[1]["diagnostic"],
        "failure remains terminal despite a 4-class status": rows[2]["action"] == "failed" and rows[2]["status"] == "4.4.7",
    }
    for name, passed in controls.items():
        if not passed:
            raise ValueError("self-test failed: " + name)

    raw = raw.replace(b"\r\n", b"\n")
    invalid = {
        "duplicate action": raw.replace(b"Action: delivered\n", b"Action: delivered\nAction: delayed\n", 1),
        "missing final recipient": raw.replace(b"Final-Recipient: rfc822; accepted@receiver.training.invalid\n", b"", 1),
        "invalid status": raw.replace(b"Status: 2.0.0", b"Status: 2.00.0", 1),
        "nested DSN": b"Content-Type: message/rfc822\n\n" + raw,
    }
    for name, case in invalid.items():
        if case == raw:
            raise ValueError("fixture was changed: " + name)
        try:
            review(case)
        except ValueError:
            continue
        raise ValueError("invalid example was accepted: " + name)
    print(f"{len(controls) + len(invalid)} checks passed")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, help="local synthetic .eml file")
    parser.add_argument("--self-test", action="store_true", help="run controls for training-dsn.eml")
    args = parser.parse_args()
    try:
        with args.file.open("rb") as stream:
            raw = stream.read(LIMIT + 1)
        report = review(raw)
        print(json.dumps(report, indent=2))
        if args.self_test:
            self_test(raw, report)
    except (OSError, ValueError, RecursionError) as exc:
        parser.exit(1, f"DSN review failed: {exc}\n")


if __name__ == "__main__":
    main()
