#!/usr/bin/env bash
# AnTT mathlib/tools/run.sh's grh path, for named theorems of one Lean module.
# Args: CHECKOUT WORK MODULE THEOREM...  CHECKOUT is the Lean project, built (`lake build MODULE`).
# Set ANTT to rattle antt/ with its release binaries built, and RUSTUP_TOOLCHAIN=nightly-2026-08-15.
# For this library: CHECKOUT is verified-garbage/lean at 99228cb with tools/NetPoly.lean at its
# top and a NetPoly lean_lib in lakefile.toml; MODULE NetPoly; THEOREM NetPoly.mul_arith_0
# NetPoly.mul_arith_1. Then copy WORK/tree/src to src/, rename `ml.` to `Vg.`, and run
# tools/native.py.
set -euo pipefail
CO=$1; WORK=$2
antt=${ANTT:?set ANTT to a checkout of rattle antt/}; top=$antt/mathlib; tr=$top/tools/translate
mod=$3; shift 3; names=("$@")
co=$CO; mkdir -p "$WORK"; work=$(cd "$WORK" && pwd)
export PATH=$antt/target/release:$HOME/.elan/bin:$HOME/.cargo/bin:$PATH
rm -rf "$work/statements" "$work/out"
ulimit -s hard
LEAN_SYSROOT=$(cd "$co" && lean --print-prefix); lean=$LEAN_SYSROOT/bin/lean
LEAN_PATH=$work/lean:$co/.lake/build/lib/lean
for p in "$co"/.lake/packages/*/; do LEAN_PATH+=:$p.lake/build/lib/lean; done
export LEAN_SYSROOT LEAN_PATH LEAN_STACK_SIZE_KB=2000000 TR_THREADS=${JOBS:-4}
"$lean" --version
echo "== build"
mkdir -p "$work/lean"; dump=$work/lean/dump
(cd "$tr/lean" && "$lean" -c "$work/lean/Dump.c" Dump.lean && "${lean}c" -O2 -o "$dump" "$work/lean/Dump.c" dump.c)
cargo build --release --offline --quiet --manifest-path "$tr/Cargo.toml" --target-dir "$work/target"
rm -rf "$work/base"; cp -rL "$tr/base" "$work/base"
(cd "$work/base" && "$lean" -o "$work/lean/TrOv.olean" TrOv.lean)
echo "== dump"
"$dump" "$work/overrides.dump" -a TrOv
"$dump" "$work/lean.dump" -i Mathlib -i "$mod" $(printf -- '-r %s ' "${names[@]}")
echo "== translate"
mkdir "$work/out"
TR_OV=$work/overrides.dump "$work/target/release/tr" run "$work/lean.dump" "$work/out" "$work/base" "${names[@]}"
echo "== check"
exec python3 "$top/tools/check.py" "$work" "$antt" "${names[@]}"
