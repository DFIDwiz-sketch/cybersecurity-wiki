#!/usr/bin/env python3
"""Compare synthetic OCI references using real SHA-256 hashes, offline."""
import hashlib
import json

INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def describe(data, media_type):
    return {"mediaType": media_type, "digest": digest(data), "size": len(data)}


def make_manifest(architecture, revision):
    config = encode({
        "architecture": architecture,
        "os": "linux",
        "config": {"Labels": {"training.revision": revision}},
        "rootfs": {"type": "layers", "diff_ids": []},
    })
    manifest = encode({
        "schemaVersion": 2, "mediaType": MANIFEST,
        "config": describe(config, CONFIG), "layers": [],
    })
    return config, manifest


def compare(index_bytes, approved_digest, platform, manifest_bytes, observed_manifest):
    if digest(index_bytes) != approved_digest:
        return "index-digest-mismatch"
    candidates = [
        item for item in json.loads(index_bytes)["manifests"]
        if item["mediaType"] == MANIFEST and item.get("platform") == platform
    ]
    if len(candidates) != 1:
        return "platform-missing-or-ambiguous"
    expected = candidates[0]
    if expected["digest"] != digest(manifest_bytes) or expected["size"] != len(manifest_bytes):
        return "manifest-bytes-mismatch"
    if observed_manifest is None:
        return "runtime-manifest-unresolved"
    return "match" if observed_manifest == expected["digest"] else "runtime-manifest-differs"


def main():
    amd_config, amd_manifest = make_manifest("amd64", "approved")
    _, arm_manifest = make_manifest("arm64", "approved")
    _, other_manifest = make_manifest("amd64", "later")
    amd = {"os": "linux", "architecture": "amd64"}
    arm = {"os": "linux", "architecture": "arm64"}
    index = encode({
        "schemaVersion": 2, "mediaType": INDEX,
        "manifests": [
            {**describe(amd_manifest, MANIFEST), "platform": amd},
            {**describe(arm_manifest, MANIFEST), "platform": arm},
        ],
    })
    approved = digest(index)
    print(f"approved index: {approved}")
    print(f"amd64 manifest: {digest(amd_manifest)}")
    print(f"arm64 manifest: {digest(arm_manifest)}")
    print(f"amd64 config:   {digest(amd_config)}")

    cases = [
        ("approved-amd64", index, amd, amd_manifest, digest(amd_manifest), "match"),
        ("approved-arm64", index, arm, arm_manifest, digest(arm_manifest), "match"),
        ("wrong-platform", index, arm, arm_manifest, digest(amd_manifest), "runtime-manifest-differs"),
        ("resolved-later", index, amd, amd_manifest, digest(other_manifest), "runtime-manifest-differs"),
        ("config-only", index, amd, amd_manifest, None, "runtime-manifest-unresolved"),
        ("no-matching-platform", index, {"os": "linux", "architecture": "s390x"},
         amd_manifest, None, "platform-missing-or-ambiguous"),
        ("reformatted-index", index + b"\n", amd, amd_manifest, digest(amd_manifest), "index-digest-mismatch"),
        ("reformatted-manifest", index, amd, amd_manifest + b"\n",
         digest(amd_manifest), "manifest-bytes-mismatch"),
    ]
    for name, index_bytes, platform, manifest_bytes, observed, expected in cases:
        result = compare(index_bytes, approved, platform, manifest_bytes, observed)
        print(f"{name}: {result}")
        if result != expected:
            raise SystemExit(f"{name}: expected {expected}, got {result}")


if __name__ == "__main__":
    main()
