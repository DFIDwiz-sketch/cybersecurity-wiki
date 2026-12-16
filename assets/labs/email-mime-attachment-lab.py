#!/usr/bin/env python3
"""Compare original message bytes with decoded MIME leaf bytes in inert fixtures."""

import argparse
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from hashlib import sha256
import json
from pathlib import Path


MAX_BYTES = 256 * 1024
TEXT = b"Fictional invoice note, amount 0.\r\n"
REVISED_TEXT = b"Fictional invoice note, amount 1.\r\n"


def make_message(data, encoding="base64", name="note.txt", disposition="attachment"):
    mail = EmailMessage(policy=policy.SMTP)
    mail["From"] = "author@example.invalid"
    mail["To"] = "recipient@example.invalid"
    mail["Subject"] = "Inert MIME evidence exercise"
    mail.set_content("This sample has no links or executable content.")
    mail.add_attachment(
        data, maintype="text", subtype="plain", cte=encoding,
        filename=name, disposition=disposition,
    )
    mail.set_boundary("MIME-LAB-OUTER")
    return mail.as_bytes()


def fixtures():
    original = make_message(TEXT)
    # Replace the encoded payload once, leaving the rest of the MIME framing intact.
    encoded = original.split(b"Content-Transfer-Encoding: base64", 1)[1]
    first_payload_line = encoded.split(b"\r\n\r\n", 1)[1].split(b"\r\n", 1)[0]
    return {
        "base64.eml": original,
        "quoted-printable.eml": make_message(TEXT, encoding="quoted-printable"),
        "renamed.eml": make_message(TEXT, name="메모.txt"),
        "changed.eml": make_message(REVISED_TEXT),
        "inline.eml": make_message(TEXT, disposition="inline"),
        "malformed.eml": original.replace(first_payload_line, b"!!!!", 1),
    }


def leaves(message, path=()):
    """Walk MIME multipart containers. Treat attached messages as opaque."""
    if message.get_content_maintype() == "multipart" and message.is_multipart():
        for index, child in enumerate(message.iter_parts(), start=1):
            yield from leaves(child, (*path, index))
    else:
        yield path or (1,), message


def inspect(raw):
    if len(raw) > MAX_BYTES:
        raise ValueError(f"message exceeds the {MAX_BYTES}-byte lab limit")
    message = BytesParser(policy=policy.default).parsebytes(raw)
    rows = []
    for path, part in leaves(message):
        name = part.get_filename()
        disposition = part.get_content_disposition()
        if name is None and disposition != "attachment":
            continue
        encoding = str(part.get("Content-Transfer-Encoding", "7bit")).strip().lower()
        decoded = None
        problems = []
        if part.is_multipart() or part.get_content_maintype() == "message":
            problems.append("embedded-message-not-decoded")
        elif encoding in {"base64", "quoted-printable", "7bit", "8bit", "binary"}:
            decoded = part.get_payload(decode=True)
        else:
            problems.append("unknown-transfer-encoding")
        for header in ("Content-Type", "Content-Disposition", "Content-Transfer-Encoding"):
            values = part.get_all(header, [])
            if len(values) > 1:
                problems.append(f"duplicate-{header.lower()}")
            for value in values:
                problems.extend(type(defect).__name__ for defect in getattr(value, "defects", ()))
        problems.extend(type(defect).__name__ for defect in part.defects)
        if problems:
            decoded = None
        rows.append({
            "part_path": ".".join(map(str, path)),
            "filename": name,
            "disposition": disposition,
            "content_type": part.get_content_type(),
            "transfer_encoding": encoding,
            "decoded_size": len(decoded) if decoded is not None else None,
            "decoded_sha256": sha256(decoded).hexdigest() if decoded is not None else None,
            "defects": problems,
        })
    return {
        "message_sha256": sha256(raw).hexdigest(),
        "message_defects": [type(defect).__name__ for defect in message.defects],
        "parts": rows,
    }


def self_test():
    values = {name: inspect(raw) for name, raw in fixtures().items()}
    baseline = values["base64.eml"]
    original, = baseline["parts"]
    quoted, = values["quoted-printable.eml"]["parts"]
    renamed, = values["renamed.eml"]["parts"]
    changed, = values["changed.eml"]["parts"]
    inline, = values["inline.eml"]["parts"]
    malformed, = values["malformed.eml"]["parts"]
    checks = {
        "baseline-part-and-bytes": original["part_path"] == "2" and
        original["decoded_sha256"] == sha256(TEXT).hexdigest(),
        "different-message-hash": baseline["message_sha256"] !=
        values["quoted-printable.eml"]["message_sha256"],
        "different-encoding-same-bytes": quoted["transfer_encoding"] == "quoted-printable" and
        quoted["decoded_sha256"] == original["decoded_sha256"],
        "encoded-filename-same-bytes": renamed["filename"] == "메모.txt" and
        renamed["decoded_sha256"] == original["decoded_sha256"],
        "same-name-different-bytes": changed["filename"] == original["filename"] and
        changed["decoded_sha256"] == sha256(REVISED_TEXT).hexdigest() and
        changed["decoded_sha256"] != original["decoded_sha256"],
        "inline-inventory": inline["disposition"] == "inline" and
        inline["decoded_sha256"] == original["decoded_sha256"],
        "malformed-hash-withheld": bool(malformed["defects"]) and
        malformed["decoded_sha256"] is None,
        "decoded-size": original["decoded_size"] == len(TEXT) == quoted["decoded_size"],
    }
    for label, ok in checks.items():
        print(f"{'PASS' if ok else 'FAIL'} {label}")
    return 0 if all(checks.values()) else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--self-test", action="store_true")
    action.add_argument("--write-fixtures", type=Path)
    action.add_argument("--inspect", type=Path)
    args = parser.parse_args()
    try:
        if args.self_test:
            return self_test()
        if args.write_fixtures is not None:
            args.write_fixtures.mkdir()
            for name, raw in fixtures().items():
                (args.write_fixtures / name).write_bytes(raw)
            return 0
        with args.inspect.open("rb") as source:
            print(json.dumps(inspect(source.read(MAX_BYTES + 1)), indent=2))
    except (ValueError, OSError) as error:
        parser.exit(1, f"{error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
