---
title: "Amazon S3 Object Checksums · Verify the Bytes and the Version"
description: "Distinguish ETags, full-object and composite checksums, then investigate a mismatch without losing the original version."
category: cloud
tags: [AWS, Amazon S3, CloudTrail, Data Integrity, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/s3-object-checksum-evidence/
---

A release download has the expected size and opens normally, but the local SHA-256 differs from the value returned by Amazon S3. Before reporting corruption, establish which version you read and what bytes each value covers. Then compare the downloaded bytes with a reference from the release process.

## 1. Identify the object and the checksum

An S3 **bucket** holds objects. The **key** is an object's name within a bucket. In a versioned general-purpose bucket, a **version ID** selects an individual version of that key. If you collect metadata for the current key and download it later without a version ID, a write between the two operations can make you compare different versions.

A **checksum** summarizes bytes so a verifier can compare what it received with a reference. CRC checksums can detect accidental corruption. A cryptographic digest such as SHA-256 is suitable for comparison with a trusted reference. Base64 and hexadecimal are two encodings of the same underlying digest bytes. An **ETag** is a separate S3 response value used by conditions such as `If-Match`. Use it as returned for conditional requests.

| Value | What it covers | How to compare it |
| --- | --- | --- |
| Version ID | An individual version under a bucket and key | Request that version for both metadata and body. |
| ETag | A validator for the object contents, with construction depending on upload and encryption | For a single-part SSE-S3 upload it can be the object MD5. AWS excludes SSE-KMS, SSE-C and multipart uploads from that whole-object MD5 interpretation. An ETag can stay the same when only metadata changes. |
| `FULL_OBJECT` checksum | The complete byte stream in order | Apply the recorded algorithm to all bytes, then compare the same encoding. |
| `COMPOSITE` checksum | A calculation over the ordered checksums of the uploaded parts | Reproduce the original part sizes and order and use the documented algorithm. A download buffer is independent of the upload part layout. |
| Independently signed release manifest | The publisher's assertion about a named artifact and its digest | Verify the signature against the approved signing identity, then check the expected full digest and release metadata. |

AWS documents `PutObject` checksums as full-object checksums. For **multipart uploads**, AWS lists SHA-256 as composite, CRC64NVME as full object, and CRC32 and CRC32C as supporting either type. AWS documents CRC64NVME as its fallback when an upload has no client-selected or client-calculated checksum. An updated SDK can select a checksum before the service sees the request. Check the returned algorithm and type for the actual version.

<figure>
  <img src="{{ '/assets/diagrams/s3-object-checksum-evidence-en.svg' | relative_url }}" alt="For the same version, full SHA-256 hashes the complete byte stream. Composite SHA-256 hashes each original upload part, then hashes those raw digests in part-number order. Both results can be encoded as Base64." width="620" height="354">
  <figcaption>SHA-256 over the full stream is a useful release reference. S3 multipart composite SHA-256 depends on the upload layout as well as the data.</figcaption>
</figure>

## 2. Follow a normal multipart upload

Consider this **fictional** release in UTC. The sizes are illustrative.

1. At 01:20, the build system calculates the full SHA-256 of `reports/release.bin` and signs a release manifest. It stores the manifest separately under release controls.
2. At 01:22, the uploader starts multipart upload with `SHA256` and a composite checksum. It sends 8 MiB and 3 MiB parts and records their part numbers, checksums and the upload ID. An upload ID refers to the in-progress upload. The completed version ID identifies the stored result.
3. At 01:23, the upload completes. The uploader records the final result, version ID and request ID. An investigator later reads those exact version attributes and obtains two ordered part sizes and the stored checksum.
4. On download, the investigator hashes the whole object and validates it against the signed manifest. For the composite comparison, they separately hash the first 8 MiB and the remaining 3 MiB, concatenate the raw 32-byte SHA-256 digests in order, and hash that concatenation. They compare the resulting digest with the reported checksum after decoding the documented representation.

The two checksums can differ while both validations succeed. If the same bytes are uploaded again with a different split, the full-byte digest stays the same while the composite value may change. AWS also documents that a copy can change a checksum because the destination can use a different layout.

## 3. Investigate a mismatch before attributing it

Start with the bucket, key and version ID. Check the retrieval path. A partial download, unpacking or decoding by a client, or a change in line endings may leave you hashing different bytes. Compare content length, the requested range, local file length and any intermediary transformations. For composite checks, compare every original part size and part number. If the attributes response is truncated, read the remaining pages before trying to reconstruct the checksum.

An unapproved writer might replace an artifact and create a new version that has a valid S3 checksum for its own bytes. This succeeds as an integrity check of the new version. Provenance depends on a separately trusted manifest and signer and on evidence tying the write to the approved release. Treat a mismatch against the **signed manifest** for the pinned version as a reason to stop distributing the artifact pending investigation.

| Observation | First follow-up |
| --- | --- |
| Stored composite SHA-256 differs from local full SHA-256 | Read `ChecksumType` and original part boundaries. Compare like with like. |
| `BadDigest` from an upload | Preserve the failing operation, request ID, checksum type, algorithm and submitted digest. Compare the bytes actually read by the upload client. Check whether a different operation later succeeded. |
| Checksum or parts absent | Check target version, whether checksum metadata exists, authorization, returned attribute selection and pagination. Report unavailable evidence explicitly. |
| Stored checksum matches, signed manifest differs | Preserve both references, verify the signature and release identity, and check for the wrong version or unauthorized replacement. |

## 4. Collect, detect and respond

For an approved, versioned **general-purpose** bucket, the following AWS CLI v2 command requests metadata only. Replace the example values with the case's approved bucket, key and version. The version-specific request requires `s3:GetObjectVersion` and `s3:GetObjectVersionAttributes`. For SSE-KMS, review effective IAM and KMS key permissions and policy with the key owner. Keep the captured output with your investigation records.

```sh
aws s3api get-object-attributes \
  --bucket evidence-training-example \
  --key reports/release.bin \
  --version-id EXAMPLE_VERSION_ID \
  --object-attributes ETag Checksum ObjectParts ObjectSize
```

Record `Checksum` and its `ChecksumType`, `ObjectSize`, `ETag`, and `ObjectParts` if returned. If `ObjectParts.IsTruncated` is true, continue with `--part-number-marker` set to `NextPartNumberMarker` and keep the same version. `HeadObject` with checksum mode can also request checksum metadata and has operation-specific KMS requirements. Neither metadata call verifies the bytes of a separately downloaded local file. Retrieve the full body through the authorized read path for that same version when you need that comparison.

For CloudTrail, verify that an S3 **data-event** selector covered the bucket or prefix and the relevant read or write at the event time. Event history does not include data events. Search `PutObject`, `CompleteMultipartUpload` and `CopyObject` for version creation and `GetObjectAttributes`, `HeadObject` or `GetObject` for verification. Preserve event time, request ID, authorizing identity, bucket/key and version where available. Join by request ID when present, using the client result and release records to establish success and identify the resulting version. CloudTrail provides API activity evidence. Preserve checksum values from the client and version metadata.

For a first detection, compare successful writes in the protected prefix against approved release identities and expected artifact versions. Alert on a manifest mismatch for the pinned version after scope and encoding checks. Route an isolated composite/full mismatch to collection review. Preserve original versions and request evidence before recovery, and restore only an approved version that passes independent verification.

## 5. Authorized offline lab

Run the <a href="{{ '/assets/labs/s3-checksum-lab.py' | relative_url }}" download>Python lab file</a> with Python 3 in an approved environment. It uses a 17-byte fixture and two in-memory parts. The parts intentionally stay below real upload limits for clarity. The script makes no AWS calls and prints bare Base64 digests for each case.

```sh
python3 s3-checksum-lab.py
```

| Case | Full digest matches baseline | Composite digest matches baseline |
| --- | --- | --- |
| Original split | Yes | Yes |
| Same bytes with a new split | Yes | No |
| Original parts in reversed order | No | No |
| One changed byte | No | No |

The expected last line is `PASS: 4 cases`. Python 3.12 ran all four cases, and OpenSSL independently reproduced both baseline digests. If a manual result differs, preserve the final newline, compare 6/11 byte boundaries for the baseline and concatenate 32 raw digest bytes per part. Concatenating hex strings or Base64 text changes the input to the outer hash. The AWS API examples are documentation-reviewed. The offline run verifies the checksum arithmetic and comparisons.

## 6. Check your reasoning

- **The full digest matches the manifest. The composite changes after a copy. Is that sufficient evidence of corruption?** No. Confirm that the replacement version contains the same bytes as the trusted reference, then compare the old and new part layouts and checksum types.
- **The S3 checksum matches and there was no approved release. Can you clear the artifact?** No. The checksum supports integrity of those bytes. Find the approved manifest and verify the signer, release identity and write history.
- **The checksum metadata is present, but the object-part list is truncated. Can you verify the composite using the first page?** Not yet. Get the remaining parts from the same version, verify the resulting layout, then recalculate.

Finish by correctly classifying all four lab cases and writing a conclusion that cites the version ID, checksum algorithm and type, and the provenance reference, or identifies what evidence you still lack.

## Official references

Reviewed 2026-12-13. Scope is the AWS documentation available on that date for current S3 general-purpose buckets and AWS CLI v2. Confirm historical SDK configuration and metadata for objects created before current defaults.

- AWS S3 User Guide, [upload integrity, checksum types and supported algorithms](https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html).
- AWS S3 API, [Object and ETag](https://docs.aws.amazon.com/AmazonS3/latest/API/API_Object.html), [GetObjectAttributes and permissions](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObjectAttributes.html), and [HeadObject checksum mode](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html).
- AWS, [CLI v2 get-object-attributes](https://docs.aws.amazon.com/cli/latest/reference/s3api/get-object-attributes.html) and [S3 CloudTrail data-event coverage](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html).

## Continue the investigation

- [S3 conditional writes]({{ '/wiki/s3-conditional-write-evidence/' | relative_url }}) for reconciling competing updates with ETags and version history.
- [S3 object reads]({{ '/wiki/s3-object-read-evidence/' | relative_url }}) for connecting byte counts and access records.
- [Artifact provenance]({{ '/wiki/artifact-provenance-evidence/' | relative_url }}) for checking the authority behind a digest.
