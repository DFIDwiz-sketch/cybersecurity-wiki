"""Exercise selected OCI layer semantics using generated tar files in memory."""

import io
from pathlib import PurePosixPath
import tarfile


def make_layer(entries):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as archive:
        for name, content in entries:
            member = tarfile.TarInfo(name)
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))
    return data.getvalue()


def apply_fixture_layer(previous, layer):
    removed = set()
    opaque = set()
    added = {}
    with tarfile.open(fileobj=io.BytesIO(layer), mode="r:") as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            # The exercise handles its own generated regular files only.
            if not member.isfile() or path.is_absolute() or ".." in path.parts:
                raise ValueError("unexpected fixture entry")
            if path.name == ".wh..wh..opq":
                opaque.add(path.parent)
            elif path.name.startswith(".wh."):
                removed.add(path.with_name(path.name[4:]))
            else:
                stream = archive.extractfile(member)
                with stream:
                    added[path] = stream.read()
    visible = {
        path: content for path, content in previous.items()
        if path not in removed
        and removed.isdisjoint(path.parents)
        and opaque.isdisjoint(path.parents)
    }
    visible.update(added)
    return visible


def main():
    base = make_layer([
        ("app/default.ini", b"mode=base"),
        ("app/debug.txt", b"base debug notes"),
        ("app/obsolete/child", b"old child"),
        ("var/state/old.db", b"old state"),
        ("var/state/cache/entry", b"old cache"),
        ("var/stateful/keep", b"similar name"),
        ("tmp/example", b"old value"),
    ])
    changes = make_layer([
        ("var/state/new.db", b"new state"),
        ("tmp/example", b"new value"),
        ("app/default.ini", b"mode=release"),
        ("app/.wh.debug.txt", b""),
        ("app/.wh.obsolete", b""),
        ("var/state/.wh..wh..opq", b""),
        ("tmp/.wh.example", b""),
    ])
    base_view = apply_fixture_layer({}, base)
    final_view = apply_fixture_layer(base_view, changes)
    p = PurePosixPath
    checks = [
        ("lower debug bytes remain", base_view[p("app/debug.txt")] == b"base debug notes"),
        ("whiteout hides lower debug name", p("app/debug.txt") not in final_view),
        ("whiteout hides directory subtree", p("app/obsolete/child") not in final_view),
        ("ordinary path is replaced", final_view[p("app/default.ini")] == b"mode=release"),
        ("opaque directory hides lower file", p("var/state/old.db") not in final_view),
        ("opaque directory hides nested lower file", p("var/state/cache/entry") not in final_view),
        ("similar sibling path stays visible", final_view[p("var/stateful/keep")] == b"similar name"),
        ("same-layer addition remains visible", final_view[p("var/state/new.db")] == b"new state"),
        ("same-layer replacement survives whiteout", final_view[p("tmp/example")] == b"new value"),
        ("whiteout markers are not visible", not any(path.name.startswith(".wh.") for path in final_view)),
    ]
    for name, result in checks:
        print(f"{'PASS' if result else 'FAIL'} {name}")
    passed = sum(result for _, result in checks)
    print(f"{passed}/{len(checks)} fictional layer checks matched.")
    return int(passed != len(checks))


if __name__ == "__main__":
    raise SystemExit(main())
