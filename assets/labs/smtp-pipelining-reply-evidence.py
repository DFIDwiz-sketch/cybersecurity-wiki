#!/usr/bin/env python3
"""Match logical replies in synthetic SMTP evidence without using a network."""

import re

REPLY_LINE = re.compile(r"([2-5][0-9]{2})(?:([- ])(.*))?")


def reply_codes(lines):
    """Read already separated reply lines, preserving multiline boundaries."""
    complete = []
    pending = None
    for line in lines:
        match = REPLY_LINE.fullmatch(line)
        if match is None:
            raise ValueError("malformed-reply")
        code_text, separator, _ = match.groups()
        code = int(code_text)
        if pending is not None and pending != code:
            raise ValueError("multiline-code-mismatch")
        if separator == "-":
            pending = code
        else:
            complete.append(code)
            pending = None
    if pending is not None:
        raise ValueError("truncated-reply")
    return complete


def review_group(commands, lines, final_lines=()):
    """Review a known MAIL, RCPT..., DATA group and a separate final reply."""
    if (len(commands) < 3 or not commands[0].startswith("MAIL FROM:")
            or commands[-1] != "DATA"
            or any(not cmd.startswith("RCPT TO:") for cmd in commands[1:-1])):
        return "unsupported-command-group", ()

    try:
        replies = reply_codes(lines)
        final = reply_codes(final_lines)
    except ValueError as error:
        return str(error), ()
    if 421 in replies and replies[-1] == 421 and len(replies) <= len(commands):
        return "server-closed-channel", ()
    if len(replies) != len(commands):
        return "command-reply-count-mismatch", ()
    recipient_codes = tuple(replies[1:-1])
    data_code = replies[-1]
    if 400 <= data_code < 600:
        return "data-refused", recipient_codes
    if data_code != 354:
        return "unverified-data-reply", recipient_codes
    if not (200 <= replies[0] < 300 and any(200 <= code < 300 for code in recipient_codes)):
        return "data-prompt-without-accepted-envelope", recipient_codes
    if not final:
        return "final-reply-unobserved", recipient_codes
    if len(final) != 1:
        return "invalid-final-reply-count", recipient_codes
    if final[0] == 250:
        return "accepted-by-this-hop", recipient_codes
    if 400 <= final[0] < 500:
        return "final-temporary-failure", recipient_codes
    if 500 <= final[0] < 600:
        return "final-permanent-failure", recipient_codes
    return "unverified-final-reply", recipient_codes


def main():
    commands = [
        "MAIL FROM:<sender@example.test>",
        "RCPT TO:<alex@example.test>",
        "RCPT TO:<robin@example.test>",
        "DATA",
    ]
    mixed = ["250 Sender OK", "250 Alex OK", "550 Robin refused", "354 Continue"]
    final_ok = ["250 2.0.0 queued as LAB-42"]
    mixed_codes = (250, 550)
    cases = [
        ("mixed recipients and final acceptance", mixed, final_ok,
         ("accepted-by-this-hop", mixed_codes)),
        ("a multiline reply is one response",
         ["250-Sender detail", "250 Sender OK", *mixed[1:]], final_ok,
         ("accepted-by-this-hop", mixed_codes)),
        ("truncated continuation", ["250-Sender detail"], (),
         ("truncated-reply", ())),
        ("different code in a continued reply", ["250-Sender detail", "550 Closing"], (),
         ("multiline-code-mismatch", ())),
        ("too few replies", mixed[:-1], (), ("command-reply-count-mismatch", ())),
        ("extra reply", [*mixed, "250 Unexpected response"], (),
         ("command-reply-count-mismatch", ())),
        ("DATA explicitly refused", ["250", "550", "450", "554 No viable recipients"], (),
         ("data-refused", (550, 450))),
        ("DATA allowed but final unknown", mixed, (), ("final-reply-unobserved", mixed_codes)),
        ("temporary failure after DATA", mixed, ["451 Queue unavailable"],
         ("final-temporary-failure", mixed_codes)),
        ("server closes with outstanding commands", ["250 Sender OK", "421 Closing"], (),
         ("server-closed-channel", ())),
    ]
    passed = 0
    for title, lines, final, expected in cases:
        actual = review_group(commands, lines, final)
        if actual == expected:
            print(f"PASS {title}: {actual}")
            passed += 1
        else:
            print(f"FAIL {title}: got {actual}, expected {expected}")
    print(f"{passed} synthetic cases passed.")
    return 0 if passed == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
