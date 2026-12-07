#!/usr/bin/env bash
# Create a new REA investigation folder from _template: ./new-rea.sh <name>
set -euo pipefail
root="$(cd "$(dirname "$0")" && pwd)"
name="$*"
[ -n "$name" ] || { echo "usage: $0 <name>" >&2; exit 1; }
if [[ "$name" =~ [[:cntrl:]] ]]; then
    echo "invalid name: control characters are not allowed" >&2
    exit 1
fi
slug="$(printf '%s' "$name" | LC_ALL=C tr '[:upper:]' '[:lower:]' | LC_ALL=C sed -E 's/[^a-z0-9._-]+/-/g; s/^-+|-+$//g')"
case "$slug" in ""|.|..|_template|rea) echo "invalid name: $name" >&2; exit 1 ;; esac
dest="$root/$slug"
# mkdir reserves the destination without following an existing symlink.
mkdir -- "$dest" || exit 1
cp -a "$root/_template/." "$dest/"
python3 - "$dest" "$name" "$(date +%F)" <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
values = {b"{{NAME}}": sys.argv[2].encode("utf-8"),
          b"{{DATE}}": sys.argv[3].encode("ascii")}
pattern = re.compile(rb"\{\{(?:NAME|DATE)\}\}")
for path in root.rglob("*"):
    if path.is_symlink() or not path.is_file():
        continue
    original = path.read_bytes()
    if b"\0" in original or not pattern.search(original):
        continue
    try:
        original.decode("utf-8")
    except UnicodeDecodeError:
        continue  # Leave binary and non-UTF-8 files untouched.
    updated = pattern.sub(lambda match: values[match.group()], original)
    path.write_bytes(updated)
PY
echo "$dest"
