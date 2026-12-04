"""Demonstrate file identity and reader offsets with temporary Linux logs."""
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import shutil


def identity(metadata):
    return metadata.st_dev, metadata.st_ino


def rename_case(root):
    active = root / "rename.log"
    archive = root / "rename.log.1"
    with active.open("ab", buffering=0) as writer, active.open("rb", buffering=0) as reader:
        writer.write(b"R01\n")
        assert reader.readline() == b"R01\n"
        before = identity(os.fstat(reader.fileno()))

        active.rename(archive)
        active.write_bytes(b"R03\n")
        writer.write(b"R02\n")

        assert identity(archive.stat()) == before
        assert identity(active.stat()) != before
        old_records = reader.read().splitlines()
        new_records = active.read_bytes().splitlines()
        assert old_records == [b"R02"] and new_records == [b"R03"]
        print("rename: previous identity retained by archive; active identity changed")
        print("rename: old reader=R02, new path=R03")


def copy_truncate_case(root):
    active = root / "copy.log"
    archive = root / "copy.log.1"
    with active.open("ab", buffering=0) as writer, active.open("rb", buffering=0) as reader:
        writer.write(b"C01-before-copy\n")
        first_read = reader.readline()
        offset = reader.tell()
        before = identity(active.stat())

        shutil.copyfile(active, archive)
        writer.write(b"C02-between-copy-and-truncate\n")
        # The exercise intentionally pauses this reader across the truncation.
        os.ftruncate(writer.fileno(), 0)
        writer.write(b"C03\n")

        assert identity(active.stat()) == before
        assert identity(archive.stat()) != before
        assert active.stat().st_size < offset
        assert reader.tell() == offset
        assert reader.read() == b""
        reader.seek(0)
        assert reader.read() == b"C03\n"
        assert b"C02" not in archive.read_bytes() + active.read_bytes()
        seen = Counter([first_read.rstrip(), *archive.read_bytes().splitlines()])
        assert seen[b"C01-before-copy"] == 2
        print("copytruncate: active identity unchanged; size below saved offset")
        print("copytruncate: stale cursor missed C03; rewind read C03")
        print("copytruncate: C02 is absent from both files")
        print("copytruncate: naive archive replay repeats C01")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="rotation-demo-") as work:
        root = Path(work)
        rename_case(root)
        copy_truncate_case(root)
