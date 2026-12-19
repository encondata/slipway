#!/bin/sh
# Refresh the Python 3.13 image's runtime constraints. ESXi has its own hashed requirements.
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -f "$work/x86_64" "$work/aarch64"; rmdir "$work"' EXIT
for arch in x86_64 aarch64; do
  uv pip compile pyproject.toml --python-version 3.13 --python-platform "$arch-unknown-linux-gnu" \
    --only-binary :all: --no-header --no-annotate > "$work/$arch"
done
diff -u "$work/x86_64" "$work/aarch64"
{
  echo "# Python 3.13 Linux runtime, amd64 and arm64. Refresh with sh scripts/lock-linux.sh."
  cat "$work/x86_64"
} > requirements-linux.txt
