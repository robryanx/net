#!/usr/bin/env bash
# AnTT mathlib/tools/run.sh's grh path, for NetField's two theorems. Args: CHECKOUT WORK
# CHECKOUT is curve25519-dalek-fork at 7245dd8d7b with tools/NetField.lean at its top and
# a NetField lean_lib in its lakefile, built with `lake build NetField`. Run with
# RUSTUP_TOOLCHAIN=nightly-2026-08-15. Then copy WORK/tree/src here and rename `ml.` to `Dalek.`.
set -euo pipefail
antt=${ANTT:?set ANTT to a checkout of rattle's antt/}; top=$antt/mathlib; tr=$top/tools/translate
names=(NetField.mul_coeffs_mod_p NetField.carryChain_mod_p)
co=$1; mkdir -p "$2"; work=$(cd "$2" && pwd)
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
"$dump" "$work/lean.dump" -i Mathlib -i NetField $(printf -- '-r %s ' "${names[@]}")
echo "== translate"
mkdir "$work/out"
TR_OV=$work/overrides.dump "$work/target/release/tr" run "$work/lean.dump" "$work/out" "$work/base" "${names[@]}"
echo "== check"
exec python3 "$top/tools/check.py" "$work" "$antt" "${names[@]}"
