#!/bin/sh
# SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

set -eu

root=$(cd "$(dirname "$0")/.." && pwd)

if [ ! -f "$root/web/Cargo.toml" ]; then
  if [ "${1:-}" = "--required" ]; then
    echo "web/Cargo.toml does not exist, nothing to build" >&2
    exit 1
  fi
  echo "web crate not present yet, skipping the wasm build"
  exit 0
fi

echo "web crate present but the wasm build is not wired yet" >&2
exit 1
