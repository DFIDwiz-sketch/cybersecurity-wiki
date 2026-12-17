"""Generate a throwaway private PKI and test delta CRLs without network I/O."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

CHECK_TIME = datetime(2026, 12, 17, tzinfo=timezone.utc)
MINUTE = timedelta(minutes=1)
PEM = serialization.Encoding.PEM
REASONS = x509.ReasonFlags


def name(label):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])


def distribution_point(label):
    return x509.DistributionPoint(
        [x509.UniformResourceIdentifier(f"http://crl.training.example/{label}.crl")],
        None, None, None,
    )


def make_fixtures(root):
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = name("Training Delta CRL CA")
    ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca_aki = x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski)
    delta_dp = x509.FreshestCRL([distribution_point("changes")])

    def certificate(subject, serial, key, is_ca=False):
        builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name)
                   .public_key(key.public_key()).serial_number(serial)
                   .not_valid_before(CHECK_TIME - timedelta(days=1))
                   .not_valid_after(CHECK_TIME + timedelta(days=1))
                   .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), True))
        if is_ca:
            builder = (builder.add_extension(ca_ski, False)
                       .add_extension(x509.KeyUsage(False, False, False, False, False,
                                                   True, True, False, False), True))
        else:
            builder = (builder.add_extension(ca_aki, False)
                       .add_extension(x509.CRLDistributionPoints(
                           [distribution_point("complete")]), False)
                       .add_extension(delta_dp, False))
        return builder.sign(ca_key, hashes.SHA256()).public_bytes(PEM)

    def crl(number, age, changes=(), base_number=None, leaf_scope_only=False):
        builder = (x509.CertificateRevocationListBuilder().issuer_name(ca_name)
                   .last_update(CHECK_TIME - age * MINUTE)
                   .next_update(CHECK_TIME + 60 * MINUTE)
                   .add_extension(x509.CRLNumber(number), False)
                   .add_extension(ca_aki, False))
        if base_number is not None:
            builder = builder.add_extension(x509.DeltaCRLIndicator(base_number), True)
        else:
            builder = builder.add_extension(delta_dp, False)
        if leaf_scope_only:
            builder = builder.add_extension(x509.IssuingDistributionPoint(
                full_name=None, relative_name=None, only_contains_user_certs=True,
                only_contains_ca_certs=False, only_some_reasons=None,
                indirect_crl=False, only_contains_attribute_certs=False,
            ), True)
        for serial, reason, minutes_ago in changes:
            entry = (x509.RevokedCertificateBuilder().serial_number(serial)
                     .revocation_date(CHECK_TIME - minutes_ago * MINUTE)
                     .add_extension(x509.CRLReason(reason), False).build())
            builder = builder.add_revoked_certificate(entry)
        return builder.sign(ca_key, hashes.SHA256()).public_bytes(PEM)

    (root / "ca.pem").write_bytes(certificate(ca_name, 1, ca_key, True))
    for filename, serial, label in [("new.pem", 21, "Newly revoked leaf"),
                                    ("held.pem", 22, "Released leaf"),
                                    ("clear.pem", 23, "Unlisted leaf")]:
        key = ec.generate_private_key(ec.SECP256R1())
        (root / filename).write_bytes(certificate(name(label), serial, key))

    hold = [(22, REASONS.certificate_hold, 90)]
    changes = [(21, REASONS.key_compromise, 11), (22, REASONS.remove_from_crl, 12)]
    delta = crl(12, 10, changes, base_number=10)
    # Negative fixture: deliberately violates the same-scope requirement.
    wrong_scope = crl(12, 10, changes, base_number=10, leaf_scope_only=True)
    bases = {9: crl(9, 40, hold), 10: crl(10, 30, hold), 11: crl(11, 20, hold)}
    (root / "delta.pem").write_bytes(delta)
    (root / "base.pem").write_bytes(bases[10])
    (root / "wrong-scope.pem").write_bytes(bases[10] + wrong_scope)
    for number in bases:
        (root / f"combined-{number}.pem").write_bytes(bases[number] + delta)


def outcome(result):
    if result.returncode == 0:
        return "passes-this-check"
    if "error 23 at" in result.stderr:
        return "revoked"
    if "error 3 at" in result.stderr:
        return "no-usable-crl"
    raise RuntimeError(result.stderr.strip() or result.stdout.strip())


CASES = [
    ("base only, new revocation absent", "base.pem", "new.pem", True, "passes-this-check"),
    ("delta support off", "combined-10.pem", "new.pem", False, "passes-this-check"),
    ("exact base, new revocation applied", "combined-10.pem", "new.pem", True, "revoked"),
    ("newer eligible base", "combined-11.pem", "new.pem", True, "revoked"),
    ("older ineligible base", "combined-9.pem", "new.pem", True, "passes-this-check"),
    ("different delta scope", "wrong-scope.pem", "new.pem", True, "passes-this-check"),
    ("base only, hold still present", "base.pem", "held.pem", True, "revoked"),
    ("delta releases the hold", "combined-10.pem", "held.pem", True, "passes-this-check"),
    ("delta alone", "delta.pem", "clear.pem", True, "no-usable-crl"),
    ("unlisted in compatible pair", "combined-10.pem", "clear.pem", True, "passes-this-check"),
]


def main():
    openssl = shutil.which("openssl")
    if openssl is None:
        raise SystemExit("Install the OpenSSL command line tool in your lab environment.")
    passed = 0
    with TemporaryDirectory(prefix="delta-crl-lab-") as temp:
        path = Path(temp)
        make_fixtures(path)
        for label, bundle, leaf, use_deltas, expected in CASES:
            command = [openssl, "verify", "-CAfile", "ca.pem", "-no-CApath", "-no-CAstore",
                       "-attime", str(int(CHECK_TIME.timestamp())), "-crl_check", "-CRLfile", bundle]
            if use_deltas:
                command.append("-use_deltas")
            result = subprocess.run([*command, leaf], cwd=path, capture_output=True, text=True)
            actual = outcome(result)
            passed += actual == expected
            print(f"{label}: {actual}")
            if actual != expected:
                print(f"  expected: {expected}")
    print(f"{passed}/{len(CASES)} matched")
    return passed != len(CASES)


if __name__ == "__main__":
    raise SystemExit(main())
