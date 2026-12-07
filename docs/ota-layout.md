# OTA image layout and standard ADB inventory

The local OTA ZIP for build 540761 was inspected without executing or flashing its contents. It contains direct image members rather than an update_engine payload. The new standard-library tools recognize the container and check conventional ADB entry names using directory metadata only.

```bash
bash scripts/fw-analyze.sh /path/to/local-ota.zip --check-adb
python3 -m unittest discover -s tests -p 'test_ota_layout.py' -v
python3 -m unittest discover -s tests -p 'test_squashfs_adb.py' -v
```

Observed on the supplied archive (SHA-256: `79180a0312bc8e583d5120894a80c20ffef046b83c5a7731d0d960da70572d32`):

- Archive: direct images; nine members; no `payload_properties.txt`.
- `system.img`: 90,353,664 bytes, SquashFS 4.0, gzip, 131,072-byte blocks.
- 1,243 directory entries examined; no regular file or symlink named `adb` or `adbd`.
- `boot.img`: 4,155,724 bytes; header not identified as a supported standard image.

The name check is limited to the supplied system image. It does not establish boot-image contents, actual device runtime state, or the availability of a supported debug interface. No device testing was performed, and no vendor image is included in this change.
