"""Inspect framing on harmless, synthetic syslog streams."""
from collections.abc import Iterable


def make_message(message_id: str, text: str) -> bytes:
    return f"<134>1 2026-12-04T01:30:00Z node-01 health - {message_id} - \ufeff{text}".encode(
        "utf-8"
    )


def frame(message: bytes) -> bytes:
    return str(len(message)).encode("ascii") + b" " + message


def read_frames(chunks: Iterable[bytes]) -> tuple[list[bytes], bytes]:
    """Decode the bounded fixture stream, preserving an unfinished final frame."""
    buffer = bytearray()
    messages = []
    for chunk in chunks:
        buffer.extend(chunk)
        while buffer:
            space = buffer.find(b" ")
            if space < 0:
                if len(buffer) > 4:
                    raise ValueError("Incomplete or oversized fixture length prefix")
                break
            prefix = buffer[:space]
            if not prefix.isdigit() or prefix.startswith(b"0") or len(prefix) > 4:
                raise ValueError("Invalid fixture length prefix")
            count = int(prefix)
            if count > 4096:
                raise ValueError("Message exceeds the exercise limit")
            end = space + 1 + count
            if len(buffer) < end:
                break
            messages.append(bytes(buffer[space + 1:end]))
            del buffer[:end]
    return messages, bytes(buffer)


def main() -> None:
    first = make_message("LAB-A", "check complete")
    second = make_message("LAB-B", "점검 완료")
    first_frame, second_frame = frame(first), frame(second)
    wire = first_frame + second_frame

    whole, tail = read_frames([wire])
    assert whole == [first, second] and not tail
    fragmented, tail = read_frames([wire[i:i + 3] for i in range(0, len(wire), 3)])
    assert fragmented == whole and not tail
    interrupted, tail = read_frames([first_frame, second_frame[:-2]])
    assert interrupted == [first] and tail == second_frame[:-2]

    decoded = second.decode("utf-8")
    assert len(second) > len(decoded)
    print(f"LAB-B: {len(second)} bytes, {len(decoded)} decoded characters")
    print(f"one read: {len(whole)} complete records")
    print(f"three-byte reads: {len(fragmented)} complete records")
    print(f"incomplete end of stream: {len(interrupted)} complete record, partial frame retained")
    print(f"same stream with an LF-only splitter: {wire.count(bytes([10]))} delimiters")


if __name__ == "__main__":
    main()
