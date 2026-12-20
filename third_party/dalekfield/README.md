# dalekfield: curve25519-dalek's field lemmas, translated to AnTT

Two lemmas about arithmetic modulo p = 2^255 − 19, as proved in Lean 4 by the
Beneficial AI Foundation's verification of curve25519-dalek, translated to AnTT
by the Lean→AnTT translator in Rattle's repository (`antt/mathlib/tools`).
`crates/field` uses them in its proofs.

- `mul_coeffs_mod_p`: the schoolbook product of two numbers of five 51-bit
  limbs, with what lies above 2^255 folded back times 19, is the same modulo p.
- `carryChain_mod_p`: carrying five coefficients into 51-bit limbs, with the last
  carry folded back times 19, keeps the number the same modulo p.

## Where it comes from

| input | version | licence |
|---|---|---|
| [curve25519-dalek-fork](https://github.com/Beneficial-AI-Foundation/curve25519-dalek-fork), `Proofs/Helpers/FieldMul.lean` and `Curve25519/Basic.lean` (authors: Markus Dablander, Hoang Le Truong, Oliver Butterley, Alessandro D'Angelo) | 7245dd8d7b | Apache-2.0, `licenses/curve25519-dalek-lean.LICENSE` |
| Mathlib | 56a00585 | Apache-2.0, `licenses/mathlib.LICENSE` |
| Lean 4 core | v4.35.0 | Apache-2.0, `licenses/lean4.LICENSE` |
| AnTT's translator and its base library (`src/Base`) | rattle 3237c149 | Apache-2.0, `licenses/antt.LICENSE` |

`tools/NetField.lean` copies the three lemmas out of `FieldMul.lean` unchanged
except that `private` is removed, so the translator can name them. In Lean they
rest on no `sorry`, only on `propext`, `Classical.choice` and `Quot.sound`.

## What's generated and what isn't

- `src/` except `src/NetNative.antt` is the translator's output (the
  declarations the two lemmas need, from Mathlib, Lean's core and dalek), with
  the library renamed from `ml` to `Dalek`. Don't edit it by hand: regenerate it
  with `tools/translate.sh`, as its header says.
- `src/NetNative.antt` is written by hand. It restates both lemmas with AnTT's
  native `+ * ^ / %`, which are what a Rattle contract means, by transporting
  them along the translator's own proofs that Lean's operations equal the native
  ones.

## What it rests on

The library rests on three axioms, listed in `antt-project.json` and by every
crate that uses it: excluded middle (`Prim.Axiom.lem`), choice
(`Prim.Axiom.ac`), and `Dalek.Base.Choice.eps`, the translator's rendering of
Lean's `Classical.choice`. The translator's `TRUST.md` describes what else a
translation trusts, such as the AnTT kernel's native arithmetic.
