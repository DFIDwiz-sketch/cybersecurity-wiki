#!/usr/bin/env python3
"""Observe an atomic symlink switch with harmless local configuration files."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory


def make_generation(root, name, revision):
    directory = root / name
    directory.mkdir()
    (directory / "revision.txt").write_text(revision + "\n", encoding="utf-8")
    return directory


def read(path):
    return path.read_text(encoding="utf-8").strip()


def main():
    with TemporaryDirectory(prefix="projection-evidence-") as work:
        root = Path(work)
        old = make_generation(root, "generation-a", "revision-a")
        new = make_generation(root, "generation-b", "revision-b")
        current = root / "..data"
        current.symlink_to(old.name, target_is_directory=True)
        visible = root / "revision.txt"
        visible.symlink_to("..data/revision.txt")
        loaded_revision = read(visible)
        original_link = os.readlink(visible)

        with visible.open(encoding="utf-8") as earlier_reader:
            original_file = os.fstat(earlier_reader.fileno())
            staged = root / "..data_tmp"
            staged.symlink_to(new.name, target_is_directory=True)
            before_switch = read(visible)
            os.replace(staged, current)
            # Mimic removal of this obsolete fixture, never a real mounted volume.
            (old / "revision.txt").unlink()
            old.rmdir()
            new_file = visible.stat()
            held_revision = earlier_reader.read().strip()
            still_loaded = loaded_revision
            loaded_revision = read(visible)
            checks = [
                ("initial path", before_switch, "revision-a"),
                ("stable visible symlink", os.readlink(visible), original_link),
                ("new generation link", os.readlink(current), new.name),
                ("new pathname read", read(visible), "revision-b"),
                ("held descriptor", held_revision, "revision-a"),
                ("inode changed", new_file.st_ino != original_file.st_ino, True),
                ("application before reload", still_loaded, "revision-a"),
                ("application after reload", loaded_revision, "revision-b"),
            ]

    failures = 0
    for name, actual, expected in checks:
        print(f"{name}: {actual}")
        if actual != expected:
            print(f"  Expected: {expected}")
            failures += 1
    print(f"{len(checks) - failures}/{len(checks)} controls passed.")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
