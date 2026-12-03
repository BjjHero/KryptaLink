#!/usr/bin/env bash
set -euo pipefail
if [[ $# -ne 2 ]]; then
    echo "Usage: $0 <secure-release-build-directory> <new-output.tar.gz>" >&2
    exit 2
fi
for tool in cmake tar gzip realpath mktemp; do
    command -v "$tool" >/dev/null || { echo "Required packaging tool missing: $tool" >&2; exit 1; }
done
build=$(realpath -- "$1")
output=$(realpath -m -- "$2")
if [[ -e $output ]]; then
    echo "Refusing to overwrite an existing release archive: $output" >&2
    exit 1
fi
epoch=${SOURCE_DATE_EPOCH:-0}
if [[ ! $epoch =~ ^[0-9]+$ ]]; then
    echo 'SOURCE_DATE_EPOCH must be a nonnegative integer.' >&2
    exit 1
fi
stage=$(mktemp -d)
archive=$(mktemp)
cleanup() {
    # Both paths are direct results of mktemp, never caller-supplied targets.
    rm -rf -- "$stage"
    rm -f -- "$archive"
}
trap cleanup EXIT
DESTDIR="$stage" cmake --install "$build" --prefix /usr/local
test -x "$stage/usr/local/bin/kryptalink"
test -x "$stage/usr/local/libexec/kryptalink-tun"
LC_ALL=C tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
    -C "$stage" -cf - usr | gzip -n >"$archive"
# A hard link publishes only after success, and refuses a concurrently created file.
# Copy to a temporary file in the destination filesystem before linking.
destination_tmp=$(mktemp "$(dirname -- "$output")/.kryptalink-package-XXXXXX")
trap 'cleanup; rm -f -- "$destination_tmp"' EXIT
cat -- "$archive" >"$destination_tmp"
chmod 0644 "$destination_tmp"
ln -- "$destination_tmp" "$output"
echo "Packaged: $output"
