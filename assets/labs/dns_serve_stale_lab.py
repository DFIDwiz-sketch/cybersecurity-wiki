#!/usr/bin/env python3
"""Model one positive DNS cache entry with a virtual clock and fictional data."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Entry:
    address: str
    expires: int


class ResolverModel:
    def __init__(self, serve_stale=True):
        self.entry = None
        self.serve_stale = serve_stale

    def query(self, now, upstream):
        if self.entry and now < self.entry.expires:
            return "FRESH", self.entry.address, self.entry.expires - now, None
        if upstream is not None:
            address, ttl = upstream
            self.entry = Entry(address, now + ttl)
            return "REFRESHED", address, ttl, None
        if self.serve_stale and self.entry and now < self.entry.expires + 40:
            return "STALE", self.entry.address, 30, 3
        return "SERVFAIL", None, None, None


def main():
    old = "192.0.2.10"
    new = "192.0.2.20"
    active = ResolverModel()
    disabled = ResolverModel(serve_stale=False)
    empty = ResolverModel()
    expiry = ResolverModel()

    steps = [
        ("prime", active, 0, (old, 20), ("REFRESHED", old, 20, None)),
        ("fresh hit", active, 15, None, ("FRESH", old, 5, None)),
        ("refresh failed", active, 21, None, ("STALE", old, 30, 3)),
        ("retry failed", active, 25, None, ("STALE", old, 30, 3)),
        ("authority recovered", active, 26, (new, 20), ("REFRESHED", new, 20, None)),
        ("new cache hit", active, 30, None, ("FRESH", new, 16, None)),
        ("disabled prime", disabled, 0, (old, 20), ("REFRESHED", old, 20, None)),
        ("stale disabled", disabled, 21, None, ("SERVFAIL", None, None, None)),
        ("no cached answer", empty, 21, None, ("SERVFAIL", None, None, None)),
        ("expiry prime", expiry, 0, (old, 20), ("REFRESHED", old, 20, None)),
        ("last eligible second", expiry, 59, None, ("STALE", old, 30, 3)),
        ("window ended", expiry, 60, None, ("SERVFAIL", None, None, None)),
    ]
    for label, model, now, upstream, expected in steps:
        observed = model.query(now, upstream)
        if observed != expected:
            raise AssertionError(f"{label}: {observed!r} != {expected!r}")
        state, address, ttl, ede = observed
        print(f"t={now:>2} {label}: {state} address={address} TTL={ttl} EDE={ede}")
    print(f"{len(steps)} simulated observations matched")


if __name__ == "__main__":
    main()
