#!/usr/bin/env python3
"""Check Linux user xattrs on disposable files and self-created GNU tar archives."""
import errno
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

NAME = "user.wiki_review"
VALUE = b"synthetic-approved-v1"
CONTENT = b"Example report. No real data.\n"


def run(args, cwd):
    env = os.environ.copy()
    env.pop("TAR_OPTIONS", None)
    env["LC_ALL"] = "C"
    return subprocess.run(
        args, cwd=cwd, env=env, check=True, timeout=15,
        stdout=subprocess.PIPE, text=True,
    ).stdout


def attribute(path):
    try:
        return os.getxattr(path, NAME)
    except OSError as exc:
        if exc.errno != errno.ENODATA:
            raise
        return None


def inode(path):
    info = path.stat()
    return info.st_dev, info.st_ino


def verify(root):
    cp, tar = (shutil.which(tool) for tool in ("cp", "tar"))
    if not cp or not tar:
        raise RuntimeError("GNU cp and GNU tar must be on PATH")
    for binary, banner in ((cp, "GNU coreutils"), (tar, "GNU tar")):
        version = run([binary, "--version"], root).splitlines()[0]
        if banner not in version:
            raise RuntimeError(f"Expected {banner}, got {version}")
        print(version)

    source = root / "report.txt"
    alias = root / "alias.txt"
    moved = root / "renamed.txt"
    plain, preserved = root / "plain.txt", root / "preserved.txt"
    digest = hashlib.sha256(CONTENT).digest()
    source.write_bytes(CONTENT)
    origin = inode(source)
    checks = 0

    def check(label, path, expected, same_inode=None):
        nonlocal checks
        seen = attribute(path)
        same = inode(path) == origin
        if seen != expected or (same_inode is not None and same != same_inode):
            raise RuntimeError(f"{label}: xattr={seen!r}; shared inode={same}")
        if hashlib.sha256(path.read_bytes()).digest() != digest:
            raise RuntimeError(f"{label}: data SHA-256 changed")
        checks += 1
        print(f"{checks:2}. {label}: xattr={seen!r}; data SHA-256 matches")

    check("fresh file", source, None)
    os.setxattr(source, NAME, VALUE)
    check("attribute added", source, VALUE, True)
    os.link(source, alias)
    check("hard link", alias, VALUE, True)
    source.rename(moved)
    check("same-filesystem rename", moved, VALUE, True)
    run([cp, "--", moved.name, plain.name], root)
    check("plain copy", plain, None, False)
    run([cp, "--preserve=xattr", "--", moved.name, preserved.name], root)
    check("xattr-preserving copy", preserved, VALUE, False)

    # Only extract archives created here, each into its own empty directory.
    flags = ["--xattrs", f"--xattrs-include={NAME}"]
    run([tar, "--format=pax", "-cf", "plain.tar", moved.name], root)
    run([tar, "--format=pax", *flags, "-cf", "tagged.tar", moved.name], root)
    trials = (
        ("plain archive with xattrs enabled on extract", "plain.tar", flags, None),
        ("tagged archive without xattrs enabled on extract", "tagged.tar", [], None),
        ("tagged archive with xattrs enabled on extract", "tagged.tar", flags, VALUE),
    )
    for number, (label, archive, options, expected) in enumerate(trials, 1):
        restored = root / f"restore-{number}"
        restored.mkdir()
        run([tar, *options, "-xf", archive, "-C", restored.name], root)
        check(label, restored / moved.name, expected, False)

    os.removexattr(alias, NAME)
    check("attribute removed through alias", moved, None, True)
    print(f"{checks}/{checks} checks matched.")


def main():
    if sys.platform != "linux":
        raise SystemExit("This script requires Linux")
    try:
        with TemporaryDirectory(prefix="wiki-xattr-") as temp:
            verify(Path(temp))
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"Lab failed: {exc}") from exc


if __name__ == "__main__":
    main()
