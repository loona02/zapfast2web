#!/bin/sh
# SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
submodule=$root/vendor/zapfast

if ! git -C "$root" submodule status -- vendor/zapfast 2>/dev/null | grep -q '^[ +]'; then
  echo "vendor/zapfast is not checked out" >&2
  exit 1
fi

if [ -n "$(git -C "$submodule" status --porcelain)" ]; then
  echo "vendor/zapfast has uncommitted changes" >&2
  exit 1
fi

set -- "$root"/patches/*.patch
if [ ! -e "$1" ]; then
  echo "patch series is empty, nothing to apply"
  exit 0
fi

git -C "$submodule" am "$@"
echo "patch series applied"
