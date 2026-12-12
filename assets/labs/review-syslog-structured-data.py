"""Inspect fictional, pre-framed RFC 5424 messages offline (Python 3.10+)."""

from dataclasses import dataclass, field
import re


SD_NAME = re.compile(r'[\x21-\x7e]{1,32}')
ESCAPED = {'"', '\\', ']'}


@dataclass
class Message:
    elements: list[tuple[str, list[tuple[str, str]]]] = field(default_factory=list)
    msg: str | None = None
    warnings: list[str] = field(default_factory=list)


def require_name(name):
    if not SD_NAME.fullmatch(name) or any(ch in name for ch in '=]"'):
        raise ValueError("invalid SD name")


def read_value(tail, pos, warnings):
    chars = []
    while pos < len(tail):
        ch = tail[pos]
        pos += 1
        if ch == '"':
            return "".join(chars), pos
        if ch == "]":
            raise ValueError("unescaped closing bracket")
        if ch == "\\":
            if pos < len(tail) and tail[pos] in ESCAPED:
                ch = tail[pos]
                pos += 1
            else:
                warnings.append("unrecognized escape preserved")
        chars.append(ch)
    raise ValueError("unterminated parameter value")


def inspect(line):
    # This training parser uses known UTF-8 input and simple version-1 headers.
    parts = line.split(" ", 6)
    if len(parts) != 7 or not re.fullmatch(r"<(?:0|[1-9][0-9]{0,2})>1", parts[0]):
        raise ValueError("expected a version-1 header and structured-data field")
    tail = parts[-1]
    output = Message()
    if tail.startswith("-"):
        pos = 1
    else:
        pos = 0
        seen = set()
        while pos < len(tail) and tail[pos] == "[":
            end = pos + 1
            while end < len(tail) and tail[end] not in (" ", "]"):
                end += 1
            sd_id = tail[pos + 1:end]
            require_name(sd_id)
            if sd_id in seen:
                raise ValueError("duplicate SD-ID")
            seen.add(sd_id)
            params = []
            pos = end
            while pos < len(tail) and tail[pos] == " ":
                match = re.match(r'([^ =\]"]+)="', tail[pos + 1:])
                if match is None:
                    raise ValueError("invalid SD parameter")
                require_name(match[1])
                pos += 1 + match.end()
                value, pos = read_value(tail, pos, output.warnings)
                params.append((match[1], value))
            if pos >= len(tail) or tail[pos] != "]":
                raise ValueError("unterminated SD element")
            output.elements.append((sd_id, params))
            pos += 1
        if not output.elements:
            raise ValueError("structured-data field is missing")
    if pos < len(tail):
        if tail[pos] != " ":
            raise ValueError("expected message delimiter")
        output.msg = tail[pos + 1:]
    return output


def main():
    header = "<134>1 2026-12-12T10:14:00Z edge-01 demo 37 CHECK "
    audit = "audit@32473"  # RFC 5612 documentation enterprise number.
    cases = [
        ("explicit NILVALUE", "- accepted", Message(msg="accepted")),
        ("adjacent elements", f'[timeQuality tzKnown="1"][{audit} action="accept"] accepted',
         Message([("timeQuality", [("tzKnown", "1")]), (audit, [("action", "accept")])], "accepted")),
        ("space starts MSG", f'[timeQuality tzKnown="1"] [{audit} action="accept"]',
         Message([("timeQuality", [("tzKnown", "1")])], f'[{audit} action="accept"]')),
        ("repeated names", f'[{audit} label="one" label="two"]',
         Message([(audit, [("label", "one"), ("label", "two")])])),
        ("escaped syntax", '[' + audit + r' note="A\]B\\C\"D"]',
         Message([(audit, [("note", 'A]B\\C"D')])])),
        ("preserved unknown escape", '[' + audit + r' note="A\q"]',
         Message([(audit, [("note", r"A\q")])], warnings=["unrecognized escape preserved"])),
        ("UTF-8 value", f'[{audit} note="점검"]', Message([(audit, [("note", "점검")])])),
        ("duplicate SD-ID", f'[{audit}][{audit}]', "duplicate SD-ID"),
        ("unescaped bracket", f'[{audit} note="A]B"]', "unescaped closing bracket"),
        ("missing close bracket", f'[{audit} action="accept"', "unterminated SD element"),
    ]
    passed = 0
    for label, payload, expected in cases:
        try:
            actual = inspect(header + payload)
        except ValueError as exc:
            actual = str(exc)
        if actual == expected:
            passed += 1
            print(f"PASS {label}")
        else:
            print(f"FAIL {label}: expected {expected!r}, observed {actual!r}")
    print(f"{passed}/{len(cases)} fictional messages matched.")
    return int(passed != len(cases))


if __name__ == "__main__":
    raise SystemExit(main())
