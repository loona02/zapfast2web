#!/bin/sh
# SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
submodule=$root/vendor/zapfast

if ! git -C "$submodule" rev-parse --git-dir >/dev/null 2>&1; then
  echo "vendor/zapfast is not checked out" >&2
  exit 1
fi

set -- "$root"/patches/*.patch
if [ ! -e "$1" ]; then
  echo "patch series is empty, nothing to verify"
  exit 0
fi

pin=$(git -C "$root" ls-tree HEAD vendor/zapfast | awk '{print $3}')
pin=$(printf '%s' "$pin" | tr -d ' ' | cut -c1-40)

# A dirty submodule cannot be reset without losing work.
if [ -n "$(git -C "$submodule" status --porcelain)" ] \
  && [ -z "${VERIFY_PATCHES_FORCE:-}" ]; then
  echo "vendor/zapfast has uncommitted changes (set VERIFY_PATCHES_FORCE=1 to discard them)" >&2
  exit 1
fi

git -C "$submodule" checkout --quiet --detach "$pin"
git -C "$submodule" am --quiet "$@"
echo "series applied on top of $(printf '%s' "$pin" | cut -c1-10):"

if cargo check --manifest-path "$submodule/Cargo.toml" \
  --target wasm32-unknown-unknown --lib --locked --quiet; then
  echo "cargo check (wasm32-unknown-unknown, lib, locked): OK"
else
  echo "cargo check (wasm32-unknown-unknown, lib, locked) failed" >&2
  exit 1
fi
