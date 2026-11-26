#!/bin/sh
# SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
submodule=$root/vendor/zapfast

if [ ! -f "$submodule/Cargo.toml" ] || ! git -C "$submodule" rev-parse HEAD >/dev/null 2>&1; then
  echo "vendor/zapfast is not checked out" >&2
  exit 1
fi

pin=$(git -C "$root" ls-tree HEAD vendor/zapfast | awk '{print $3}' | tr -d ' ')
pin=$(printf '%s' "$pin" | cut -c1-40)
head=$(git -C "$submodule" rev-parse HEAD)
if [ "$head" != "$pin" ] && [ -z "$(git -C "$submodule" log --format=%H "$pin..$head" 2>/dev/null)" ]; then
  echo "vendor/zapfast is not at the pin and has no series on top. Did you run scripts/apply-patches.sh?" >&2
  exit 1
fi

if [ ! -f "$root/web/Cargo.toml" ]; then
  echo "web/Cargo.toml does not exist, nothing to build" >&2
  exit 1
fi

profile=release
outdir=pkg
if [ "${1:-}" = "--debug" ]; then
  profile=dev
  outdir=pkgdbg
fi

cd "$root/web"
cargo build --profile "$profile" --target wasm32-unknown-unknown
wasmdir=target/wasm32-unknown-unknown/release
[ "$profile" = dev ] && wasmdir=target/wasm32-unknown-unknown/debug
wasm-bindgen --target web --out-dir "$outdir" "$wasmdir/zapfast_web.wasm"

if [ "$outdir" = "pkg" ]; then
  cp "$outdir/zapfast_web.js" "$outdir/zapfast.js"
  cp "$outdir/zapfast_web_bg.wasm" "$outdir/zapfast_bg.wasm"
  cp "$outdir/zapfast_web.d.ts" "$outdir/zapfast.d.ts"

  cap=$((25 * 1024 * 1024))
  for wasm in "$outdir"/zapfast_web_bg.wasm "$outdir"/zapfast_bg.wasm; do
    [ -f "$wasm" ] || continue
    if command -v wasm-opt >/dev/null 2>&1; then
      tmp="$wasm.opt"
      if wasm-opt "$wasm" -Oz --strip-debug --strip-producers -o "$tmp" 2>/dev/null; then
        mv "$tmp" "$wasm"
      else
        rm -f "$tmp"
      fi
    fi
    size=$(stat -c %s "$wasm")
    if [ "$size" -ge "$cap" ]; then
      echo "$wasm is $size bytes, over the 25 MiB asset cap" >&2
      exit 1
    fi
  done
fi

echo "built web/$outdir"
