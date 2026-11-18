# Patch series

Target-gated patches carried on top of `vendor/zapfast`. The series is
what makes zapfast build for the browser: wasm dependency swaps in
`Cargo.toml` and `cfg` gates on the files that import native-only crates.

- One patch per logical change, in `git format-patch` format, named
  `NNNN-*.patch` and applied in lexical order.
- To create or update a patch: inside `vendor/zapfast`, branch off the
  pinned upstream commit (`git ls-tree HEAD vendor/zapfast` from the repo
  root shows the pin), commit your change, then
  `git format-patch <pin>..HEAD -o ../../patches/`.
- To apply: `scripts/apply-patches.sh` (wraps `git am`, refuses a dirty
  submodule).
- Keep every patch minimal and upstreamable: `cfg` gating only, no
  gratuitous refactors. The weekly rebase bot replays this series onto
  upstream zapfast HEAD and opens a pull request; clean patches keep that
  cheap.
