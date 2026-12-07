# Firmware provenance checkpoint (issue #2)

Status: candidate OTA reported; archive bytes and signature not independently verified.

## Evidence

- [Issue #2](https://github.com/RemiPelloux/HackoogleMini/issues/2) reports an OTA package for board `joplin-b4`, build 540761, and stable channel.
- [Courk's 2020 Home Mini hardware study](https://courk.cc/running-custom-code-google-home-mini-part1) independently identifies `joplin-b4` as the kernel hardware identifier of the first-generation Home Mini. This supports the reported board match, but does not authenticate the new package.
- The project's device observations identify the product as `mushroom`. Product and board identifiers are different fields, not necessarily conflicting names.
- A local retrieval attempt for the reported URL failed at DNS resolution in the execution environment. No archive size, digest, contents or signing result is asserted here.

## Read-only inventory

Keep the original archive and filename unchanged in `target/`. From repository root:

```sh
python3 scripts/firmware_manifest.py target/<original-archive>.zip --verify
```

The command reports SHA-256, byte length, filename claims, member inventory, and ZIP integrity as JSON. Supply `--expected-sha256` only when you have an independently trusted digest. `--board` and `--build` compare filename claims, not internal authenticated metadata. `--max-mib` limits the total uncompressed bytes read during CRC verification. Exit status: 0 for no flagged issues, 1 for failed checks, 2 for invalid inputs or unreadable archives.

Neither a matching filename nor a valid CRC proves vendor authenticity, installability, or compatibility. Do not flash a package based on this report. Vendor signature validation and compatibility verification are separate, unresolved steps.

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
