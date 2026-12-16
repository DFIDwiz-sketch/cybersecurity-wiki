"""Offline DNS64 and NAT64 evidence exercise. Uses documentation addresses."""
from dataclasses import dataclass, replace
from ipaddress import IPv4Address, IPv6Address, IPv6Network

PREFIX_LENGTHS = {32, 40, 48, 56, 64, 96}
LAB_PREFIX = IPv6Network("2001:db8:122:344::/96")
LAB_IPV4 = "192.0.2.33"
LAB_AAAA = "2001:db8:122:344::c000:221"


def embed(prefix, ipv4):
    """Build the canonical RFC 6052 representation, with zero suffix."""
    if prefix.prefixlen not in PREFIX_LENGTHS:
        raise ValueError("RFC 6052 prefix length required")
    if prefix.prefixlen == 96 and prefix.network_address.packed[8] != 0:
        raise ValueError("reserved octet in /96 prefix must be zero")
    address = bytearray(prefix.network_address.packed)
    encoded = IPv4Address(ipv4).packed
    offset = prefix.prefixlen // 8
    if prefix.prefixlen == 96:
        address[12:] = encoded
    else:
        before_u = 8 - offset
        address[offset:8] = encoded[:before_u]
        address[9:9 + 4 - before_u] = encoded[before_u:]
    return IPv6Address(bytes(address))


@dataclass(frozen=True)
class DnsEvidence:
    upstream_aaaa_result: str
    client_aaaa: tuple = ()
    upstream_a: tuple = ()
    upstream_aaaa: tuple = ()


def interpret_dns(evidence):
    # The fixture already restricts all records to one owner, time and DNS view.
    result = evidence.upstream_aaaa_result
    actual = {IPv6Address(address) for address in evidence.client_aaaa}
    if result in {"NXDOMAIN", "SERVFAIL"}:
        return "upstream-error" if not actual else "compare-resolver-policy"
    if result == "AAAA":
        native = {IPv6Address(address) for address in evidence.upstream_aaaa}
        return "native-aaaa" if actual and actual == native else "compare-resolver-policy"
    if result != "NODATA":
        raise ValueError("unknown fixture outcome")
    if not actual:
        return "no-client-aaaa"
    if not evidence.upstream_a:
        return "a-evidence-missing"
    expected = {embed(LAB_PREFIX, address) for address in evidence.upstream_a}
    return "consistent-with-dns64" if actual == expected else "compare-resolver-policy"


@dataclass(frozen=True)
class Flow:
    instance: str
    protocol: str
    src: str
    sport: int
    dst: str
    dport: int
    second: int


@dataclass(frozen=True)
class Mapping:
    ingress: Flow
    egress: Flow
    first_second: int
    last_second: int


def tuple_key(flow):
    return (
        flow.instance, flow.protocol, flow.src, flow.sport, flow.dst, flow.dport
    )


def join_translation(ingress, egress, mapping):
    # The time bounds are synthetic UTC seconds from one fixture clock.
    ports_match = ingress.dport == egress.dport
    addresses_match = IPv6Address(ingress.dst) == embed(LAB_PREFIX, egress.dst)
    in_window = (
        mapping.first_second <= ingress.second <= egress.second <= mapping.last_second
    )
    observed_pair = (
        tuple_key(ingress) == tuple_key(mapping.ingress)
        and tuple_key(egress) == tuple_key(mapping.egress)
    )
    return ports_match and addresses_match and in_window and observed_pair


# Independently listed expected encodings from RFC 6052, section 2.4.
VECTORS = (
    ("2001:db8::/32", "2001:db8:c000:221::"),
    ("2001:db8:100::/40", "2001:db8:1c0:2:21::"),
    ("2001:db8:122::/48", "2001:db8:122:c000:2:2100::"),
    ("2001:db8:122:300::/56", "2001:db8:122:3c0:0:221::"),
    ("2001:db8:122:344::/64", "2001:db8:122:344:c0:2:2100::"),
    (str(LAB_PREFIX), LAB_AAAA),
)

DNS_CASES = (
    ("native", DnsEvidence("AAAA", ("2001:db8:9::9",),
                           upstream_aaaa=("2001:db8:9::9",)), "native-aaaa"),
    ("synthesis", DnsEvidence("NODATA", (LAB_AAAA,), (LAB_IPV4,)), "consistent-with-dns64"),
    ("no-name", DnsEvidence("NXDOMAIN"), "upstream-error"),
    ("resolver-failure", DnsEvidence("SERVFAIL"), "upstream-error"),
    ("missing-A", DnsEvidence("NODATA", (LAB_AAAA,)), "a-evidence-missing"),
    ("different-prefix", DnsEvidence("NODATA", ("2001:db8::c000:221",), (LAB_IPV4,)),
     "compare-resolver-policy"),
    ("different-v4", DnsEvidence("NODATA", (LAB_AAAA,), ("192.0.2.34",)),
     "compare-resolver-policy"),
    ("no-client-AAAA", DnsEvidence("NODATA", upstream_a=(LAB_IPV4,)), "no-client-aaaa"),
)


def main():
    checked = 0
    for prefix, expected in VECTORS:
        actual = embed(IPv6Network(prefix), LAB_IPV4)
        if actual != IPv6Address(expected):
            raise ValueError(f"{prefix}: got {actual}, expected {expected}")
        print(f"{prefix}: {actual}")
        checked += 1

    for name, evidence, expected in DNS_CASES:
        actual = interpret_dns(evidence)
        if actual != expected:
            raise ValueError(f"{name}: got {actual}, expected {expected}")
        print(f"{name}: {actual}")
        checked += 1

    ingress = Flow("translator-A", "TCP", "2001:db8:1::7", 51420, LAB_AAAA, 443, 40)
    egress = Flow("translator-A", "TCP", "198.51.100.7", 62010, LAB_IPV4, 443, 41)
    mapping = Mapping(ingress, egress, 37, 120)
    flow_cases = (
        ("mapped-flow", egress, True),
        ("wrong-source-port", replace(egress, sport=62011), False),
        ("outside-mapping-lifetime", replace(egress, second=121), False),
        ("different-translator", replace(egress, instance="translator-B"), False),
    )
    for name, observed, expected in flow_cases:
        actual = join_translation(ingress, observed, mapping)
        if actual != expected:
            raise ValueError(f"{name}: got {actual}, expected {expected}")
        print(f"{name}: {'linked' if actual else 'unproven'}")
        checked += 1

    print(f"{checked}/18 checks matched.")


if __name__ == "__main__":
    main()
