#!/bin/sh
set -eu

bin="${1:-}"
if [ -z "$bin" ] || [ ! -f "$bin" ]; then
    echo "usage: audit-binary /input/agent" >&2
    exit 2
fi

echo "== file =="
file "$bin"

echo "== sha256 =="
sha256sum "$bin"

echo "== interpreter =="
readelf -l "$bin" 2>/dev/null | sed -n '/Requesting program interpreter/p' || true

echo "== required glibc symbols =="
readelf --version-info "$bin" 2>/dev/null \
    | sed -n 's/.*\(GLIBC_[0-9][0-9.]*\).*/\1/p' \
    | sort -Vu || true

echo "== dynamic dependencies =="
readelf -d "$bin" 2>/dev/null | sed -n '/NEEDED/p' || true

echo "== host loader check only =="
echo "The inspected binary is not executed by this image."
