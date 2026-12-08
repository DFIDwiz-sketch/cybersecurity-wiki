#!/usr/bin/env python3
"""Trace normalized DMARC answers from synthetic fixtures. Uses no network."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Policy:
    p: str
    sp: str = ""
    np: str = ""
    psd: str = ""


class UnresolvedDNS(Exception):
    """The simulated resolver did not return a definite answer."""


def candidates(domain):
    """List domains before adding the _dmarc label, longest first."""
    labels = domain.split(".")
    yield domain
    for count in range(min(7, len(labels) - 1), 0, -1):
        yield ".".join(labels[-count:])


def lookup(answers, domain):
    record = answers.get(domain)
    if record == "SERVFAIL":
        raise UnresolvedDNS("_dmarc." + domain)
    return record


def walk(answers, domain):
    records = {}
    for candidate in candidates(domain):
        record = lookup(answers, candidate)
        if record is not None:
            records[candidate] = record
            if record.psd in ("n", "y"):
                break
    return records


def organization(domain, records):
    """Return the alignment boundary and the optional PSD fallback."""
    for name, record in records.items():
        if record.psd == "n":
            return name, None
        if record.psd == "y" and name != domain:
            labels = len(name.split(".")) + 1
            return ".".join(domain.split(".")[-labels:]), name
    if records:
        return next(reversed(records)), None
    return domain, None


def policy_for(answers, author, exists):
    """Return (policy owner, selected tag, requested assessment policy)."""
    direct = lookup(answers, author)
    if direct is not None:
        return author, "p", direct.p
    records = walk(answers, author)
    org, psd = organization(author, records)
    owner = org if org in records else psd
    if owner is None:
        return None
    record = records[owner]
    if not exists and record.np:
        return owner, "np", record.np
    if record.sp:
        return owner, "sp", record.sp
    return owner, "p", record.p


def aligned(answers, author, authenticated, strict=False):
    """Compare a single already-authenticated domain."""
    if strict or author == authenticated:
        return author == authenticated
    author_org, _ = organization(author, walk(answers, author))
    authenticated_org, _ = organization(authenticated, walk(answers, authenticated))
    return author_org == authenticated_org


def check(label, observed, expected):
    if observed != expected:
        raise AssertionError(f"{label}: expected {expected!r}, got {observed!r}")
    print(f"{label}: {observed}")


def main():
    parent = {
        "studio.example": Policy(p="reject", sp="quarantine", np="reject"),
    }
    author = "news.studio.example"
    direct = {**parent, author: Policy(p="none")}
    check("direct policy", policy_for(direct, author, True), (author, "p", "none"))
    signer = "sign.studio.example"
    check("relaxed and strict", (aligned(direct, author, signer),
                                  aligned(direct, author, signer, strict=True)), (True, False))
    check("existing subdomain", policy_for(parent, author, True),
          ("studio.example", "sp", "quarantine"))
    check("nonexistent subdomain", policy_for(parent, author, False),
          ("studio.example", "np", "reject"))
    without_np = {"studio.example": Policy(p="reject", sp="quarantine")}
    check("nonexistent with no np", policy_for(without_np, author, False),
          ("studio.example", "sp", "quarantine"))
    delegated = {**parent, author: Policy(p="none", psd="n")}
    check("psd=n boundary", organization(author, walk(delegated, author)), (author, None))
    shared = {"relay.example": Policy(p="reject", psd="y")}
    team = "news.green.relay.example"
    check("psd=y boundary and policy", (organization(team, walk(shared, team)),
                                         policy_for(shared, team, True)),
          (("green.relay.example", "relay.example"), ("relay.example", "p", "reject")))
    check("separate tenants", aligned(shared, team, "sign.blue.relay.example"), False)
    check("no policy", policy_for({}, author, True), None)
    try:
        policy_for({**parent, author: "SERVFAIL"}, author, True)
    except UnresolvedDNS as error:
        check("unresolved", str(error), "_dmarc.news.studio.example")
    else:
        raise AssertionError("SERVFAIL must stay separate from absence")
    deep = "a.b.c.d.e.f.g.studio.example"
    queries = tuple(candidates(deep))
    check("bounded walk", (len(queries), queries[1]), (8, "c.d.e.f.g.studio.example"))


if __name__ == "__main__":
    main()
