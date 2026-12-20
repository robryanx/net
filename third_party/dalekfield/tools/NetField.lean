/-
The field lemmas that net's X25519 needs, copied from the Beneficial AI
Foundation's curve25519-dalek verification (Proofs/Helpers/FieldMul.lean at
commit 7245dd8d7b of curve25519-dalek-fork), Apache 2.0. Authors of the
original: Markus Dablander, Hoang Le Truong, Oliver Butterley. Only `private`
was removed, so that the translator can name them.
-/
module
public import Curve25519.Basic
public import Mathlib.Tactic.LinearCombination
public import Mathlib.Tactic.Ring
public section

open curve25519

namespace NetField

theorem mul_coeffs_mod_p {a0 a1 a2 a3 a4 b0 b1 b2 b3 b4 c0 c1 c2 c3 c4 : ℕ}
    (hc0 : c0 = a0 * b0 + 19 * (a4 * b1 + a3 * b2 + a2 * b3 + a1 * b4))
    (hc1 : c1 = a1 * b0 + a0 * b1 + 19 * (a4 * b2 + a3 * b3 + a2 * b4))
    (hc2 : c2 = a2 * b0 + a1 * b1 + a0 * b2 + 19 * (a4 * b3 + a3 * b4))
    (hc3 : c3 = a3 * b0 + a2 * b1 + a1 * b2 + a0 * b3 + 19 * (a4 * b4))
    (hc4 : c4 = a4 * b0 + a3 * b1 + a2 * b2 + a1 * b3 + a0 * b4) :
    (c0 + 2 ^ 51 * c1 + 2 ^ 102 * c2 + 2 ^ 153 * c3 + 2 ^ 204 * c4) % p =
      (a0 + 2 ^ 51 * a1 + 2 ^ 102 * a2 + 2 ^ 153 * a3 + 2 ^ 204 * a4) *
        (b0 + 2 ^ 51 * b1 + 2 ^ 102 * b2 + 2 ^ 153 * b3 + 2 ^ 204 * b4) % p := by
  subst hc0 hc1 hc2 hc3 hc4
  rw [← ZMod.natCast_eq_natCast_iff']
  push_cast
  linear_combination (-(a4 * b1 + a3 * b2 + a2 * b3 + a1 * b4 : ZMod p)
    - 2 ^ 51 * (a4 * b2 + a3 * b3 + a2 * b4) - 2 ^ 102 * (a4 * b3 + a3 * b4)
    - 2 ^ 153 * (a4 * b4)) * two_pow_255_eq_nineteen

/-- One pass of the carry chain: if the coefficients `c_i` are split as
`c_i + q_{i-1} = l_i + 2^51 q_i` and the top carry `q_4` is folded back with weight `19` into
`r_0 + 2^51 r_1`, the represented value is unchanged modulo `p`. -/
theorem carry_mod_p {c0 c1 c2 c3 c4 l0 l1 l2 l3 l4 q0 q1 q2 q3 q4 r0 r1 : ℕ}
    (h0 : c0 = l0 + 2 ^ 51 * q0) (h1 : c1 + q0 = l1 + 2 ^ 51 * q1)
    (h2 : c2 + q1 = l2 + 2 ^ 51 * q2) (h3 : c3 + q2 = l3 + 2 ^ 51 * q3)
    (h4 : c4 + q3 = l4 + 2 ^ 51 * q4) (hr : r0 + 2 ^ 51 * r1 = l0 + 19 * q4 + 2 ^ 51 * l1) :
    (r0 + 2 ^ 51 * r1 + 2 ^ 102 * l2 + 2 ^ 153 * l3 + 2 ^ 204 * l4) % p =
      (c0 + 2 ^ 51 * c1 + 2 ^ 102 * c2 + 2 ^ 153 * c3 + 2 ^ 204 * c4) % p := by
  rw [← ZMod.natCast_eq_natCast_iff']
  have h255 := two_pow_255_eq_nineteen
  push_cast
  apply_fun ((↑) : ℕ → ZMod p) at h0 h1 h2 h3 h4 hr
  push_cast at h0 h1 h2 h3 h4 hr
  linear_combination hr - h0 - 2 ^ 51 * h1 - 2 ^ 102 * h2 - 2 ^ 153 * h3 - 2 ^ 204 * h4
    - (q4 : ZMod p) * h255

/-- The carry chain of `mul` and `square_limbs` in closed form: the coefficients `c_i` are carried
into 51-bit limbs `r_2, r_3, r_4`, and the final carry is folded back with weight `19` into
`r_0 + 2^51 r_1`. The represented value is unchanged modulo `p`. -/
theorem carryChain_mod_p (c0 c1 c2 c3 c4 : ℕ) {r0 r1 r2 r3 r4 : ℕ}
    (hr2 : r2 = (c2 + (c1 + c0 / 2 ^ 51) / 2 ^ 51) % 2 ^ 51)
    (hr3 : r3 = (c3 + (c2 + (c1 + c0 / 2 ^ 51) / 2 ^ 51) / 2 ^ 51) % 2 ^ 51)
    (hr4 : r4 = (c4 + (c3 + (c2 + (c1 + c0 / 2 ^ 51) / 2 ^ 51) / 2 ^ 51) / 2 ^ 51) % 2 ^ 51)
    (hr : r0 + 2 ^ 51 * r1 = c0 % 2 ^ 51 + 2 ^ 51 * ((c1 + c0 / 2 ^ 51) % 2 ^ 51) +
      19 * ((c4 + (c3 + (c2 + (c1 + c0 / 2 ^ 51) / 2 ^ 51) / 2 ^ 51) / 2 ^ 51) / 2 ^ 51)) :
    (r0 + 2 ^ 51 * r1 + 2 ^ 102 * r2 + 2 ^ 153 * r3 + 2 ^ 204 * r4) % p =
      (c0 + 2 ^ 51 * c1 + 2 ^ 102 * c2 + 2 ^ 153 * c3 + 2 ^ 204 * c4) % p := by
  subst hr2 hr3 hr4
  set t1 := c1 + c0 / 2 ^ 51
  set t2 := c2 + t1 / 2 ^ 51
  set t3 := c3 + t2 / 2 ^ 51
  set t4 := c4 + t3 / 2 ^ 51
  exact carry_mod_p (Nat.mod_add_div c0 _).symm (Nat.mod_add_div t1 _).symm
    (Nat.mod_add_div t2 _).symm (Nat.mod_add_div t3 _).symm (Nat.mod_add_div t4 _).symm
    (by rw [hr]; ring)

end NetField
