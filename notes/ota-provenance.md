# Firmware provenance checkpoint (issue #2)

Status: a contributor-supplied copy has passed local archive integrity and embedded-signature checks; vendor trust and device installability remain unverified.

## Evidence

- [Issue #2](https://github.com/RemiPelloux/HackoogleMini/issues/2) reports an OTA package for board `joplin-b4`, build 540761, and stable channel.
- [Courk's 2020 Home Mini hardware study](https://courk.cc/running-custom-code-google-home-mini-part1) independently identifies `joplin-b4` as the kernel hardware identifier of the first-generation Home Mini. This supports the reported board match, but does not authenticate the new package.
- The project's device observations identify the product as `mushroom`. Product and board identifiers are different fields, not necessarily conflicting names.
- Direct retrieval failed in the execution environment. A contributor subsequently supplied a local copy bearing the exact filename reported in issue #2. The findings below concern that copy only.

## Observed artifact integrity

| Check | Result |
| --- | --- |
| File length | 95,990,069 bytes |
| SHA-256 | `79180a0312bc8e583d5120894a80c20ffef046b83c5a7731d0d960da70572d32` |
| SHA-1 | `306c410f30d96e6fdc4aa221a027510d17adf9ef` (matches filename suffix) |
| ZIP integrity | All 9 members passed CRC validation |
| Internal product | `mushroom` |
| Internal board | `joplin-b4` |
| Internal build | `540761` |
| Internal channel | `stable-channel` |
| Embedded signature | CMS verification succeeded using the included signer certificate, with external chain validation disabled |
| Signer certificate SHA-256 | `064efdcf4877205a32fc745763337540e13a1058a2da9829e77e1e41257af68b` (matches embedded OTA certificate) |

The certificate is self-issued by subject/issuer name. No independent trusted vendor certificate was available for comparison. This establishes internal cryptographic consistency, not Google authenticity, device acceptance, or safety to install. The original archive was not modified; its SHA-256 and SHA-1 were unchanged after inspection. No firmware bytes or certificate material are committed.

## Read-only inventory

Keep the original archive and filename unchanged in `target/`. From repository root:

```sh
python3 scripts/firmware_manifest.py target/<original-archive>.zip --verify
```

The command reports SHA-256, byte length, filename claims, member inventory, and ZIP integrity as JSON. Supply `--expected-sha256` only when you have an independently trusted digest. `--board` and `--build` compare filename claims, not internal authenticated metadata. `--max-mib` limits the total uncompressed bytes read during CRC verification. Exit status: 0 for no flagged issues, 1 for failed checks, 2 for invalid inputs or unreadable archives.

Neither a matching filename nor a valid CRC proves vendor authenticity, installability, or compatibility. Do not flash a package based on this report. Independent vendor trust validation and compatibility verification are separate, unresolved steps.

## Compare independently obtained copies

A successful `--verify` report includes SHA-256 for each file member. Contributors can exchange the JSON reports without redistributing the firmware archive.

```sh
python3 scripts/firmware_manifest.py target/<original-archive>.zip --verify > local-manifest.json
python3 scripts/firmware_manifest.py target/<original-archive>.zip --compare-report peer-manifest.json
```

The comparison independently verifies the local archive and reports whether the entire archive digest matches, whether file-member contents match, and the added, removed, changed, and unchanged members. Different ZIP packaging can preserve identical file contents, but is still an archive digest mismatch (exit 1). An external JSON report is a claim and must not be treated as an authenticated vendor signature. Directory entries and ZIP packaging metadata are not included in member-content equality.

## Offline regression tests

```sh
python3 -m unittest discover -s tests -p test_firmware_manifest.py -v
```

Fixtures are synthetic. No vendor binaries or device data are committed.

## Reproducible signature verification

The read-only `scripts/ota_signature.py` requires Python 3 and OpenSSL. Run it on the original archive:

```sh
python3 scripts/ota_signature.py path/to/archive.zip
python3 -m unittest discover -s tests -p test_ota_signature.py -v
```

An independently trusted signer fingerprint can be supplied with `--trusted-cert-sha256`. Without a pin, the tool reports signature integrity but explicitly leaves trust unestablished. A pin mismatch exits with status 1; parsing or signature failures exit with status 2. Do not use the fingerprint extracted from an untrusted package as its own trust anchor.

On the supplied 95,990,069-byte archive, the verifier checked 95,988,688 signed bytes, reproduced the recorded archive and signer digests, and returned `signature_valid: true`, `embedded_certificate_matches: true`, and `trust: not established`. A deliberately incorrect pin returned exit 1. Nine synthetic regression tests passed, including content tampering, mismatched and duplicate certificates, malformed footers, and unsigned archives. Temporary scratch storage is approximately the archive size; the input remains unchanged. This does not establish device installability or vendor authenticity.

## Signed identity checkpoint

The signature verifier now parses the embedded OTA metadata from the exact private snapshot that passed CMS verification, rather than rereading the original input after verification. Metadata is optional for signature-only checks; explicit expected identity fields fail closed if absent or different. Duplicate metadata members/keys, invalid UTF-8 and oversized metadata are rejected. Use `--expected-board`, `--expected-build`, `--expected-device`, and `--expected-channel` to check the corresponding literal signed claims. Identity and independent signer trust remain separate checks.

The supplied archive passed all four expected identity checks. Its signed metadata SHA-256 is `9cf55470506e0beb78eb83a142e8ea69460c254e088c86f2df9c738386dd97ab`. The overall archive digest was unchanged after verification. All 17 signature regression tests passed, including eight new identity and snapshot-consistency tests. No external trusted signer pin has been established, and actual device compatibility remains untested.
