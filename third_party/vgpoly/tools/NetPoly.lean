module

public import VerifiedGarbage.Proof.Poly1305.Limbs32
public import Mathlib.Tactic.NormNum
public section

set_option linter.unusedSimpArgs false

/-! Limbs32's lemmas for translation to AnTT, written for net: `val5`, `key` and `topMax`
written out, each inequality `x < c` as `x / c = 0` (`x ≤ c` as `x / (c + 1) = 0`), and each
conjunct of a conclusion its own theorem. Each is proved by the original. -/

namespace NetPoly
open VG.Spec.Poly1305 (P)

theorem add_arith_0 {h0 h1 h2 h3 h4 m0 m1 m2 m3 pad a0 a1 a2 a3 c1 c2 c3 c4 : Nat}
    (hh0 : (h0) / (2 ^ 32) = 0)
    (hh1 : (h1) / (2 ^ 32) = 0)
    (hh2 : (h2) / (2 ^ 32) = 0)
    (hh3 : (h3) / (2 ^ 32) = 0)
    (hm0 : (m0) / (2 ^ 32) = 0)
    (hm1 : (m1) / (2 ^ 32) = 0)
    (hm2 : (m2) / (2 ^ 32) = 0)
    (hm3 : (m3) / (2 ^ 32) = 0)
    (hpad : (pad) / (1 + 1) = 0)
    (hc : (5 * (h4 / 4)) / (2 ^ 32) = 0)
    (e0 : a0 + 2 ^ 32 * c1 = h0 + 5 * (h4 / 4) + m0)
    (e1 : a1 + 2 ^ 32 * c2 = h1 + c1 + m1)
    (e2 : a2 + 2 ^ 32 * c3 = h2 + c2 + m2)
    (e3 : a3 + 2 ^ 32 * c4 = h3 + c3 + m3) :
    (a0 + 2 ^ 32 * a1 + 2 ^ 64 * a2 + 2 ^ 96 * a3 + 2 ^ 128 * (h4 % 4 + c4 + pad)) % P = ((h0 + 2 ^ 32 * h1 + 2 ^ 64 * h2 + 2 ^ 96 * h3 + 2 ^ 128 * h4) + (m0 + 2 ^ 32 * m1 + 2 ^ 64 * m2 + 2 ^ 96 * m3) + 2 ^ 128 * pad) % P := by
  have := VG.Proof.Poly1305.Limbs32.add_arith (h0 := h0) (h1 := h1) (h2 := h2) (h3 := h3) (h4 := h4) (m0 := m0) (m1 := m1) (m2 := m2) (m3 := m3) (pad := pad) (a0 := a0) (a1 := a1) (a2 := a2) (a3 := a3) (c1 := c1) (c2 := c2) (c3 := c3) (c4 := c4) (Nat.lt_of_div_eq_zero (by norm_num) hh0) (Nat.lt_of_div_eq_zero (by norm_num) hh1) (Nat.lt_of_div_eq_zero (by norm_num) hh2) (Nat.lt_of_div_eq_zero (by norm_num) hh3) (Nat.lt_of_div_eq_zero (by norm_num) hm0) (Nat.lt_of_div_eq_zero (by norm_num) hm1) (Nat.lt_of_div_eq_zero (by norm_num) hm2) (Nat.lt_of_div_eq_zero (by norm_num) hm3) (Nat.le_of_lt_succ (Nat.lt_of_div_eq_zero (by norm_num) hpad)) (Nat.lt_of_div_eq_zero (by norm_num) hc) e0 e1 e2 e3
  simp only [VG.Proof.Poly1305.Limbs32.val5, VG.Proof.Poly1305.Limbs32.key, VG.Proof.Poly1305.Limbs32.topMax] at this
  exact this.1

theorem add_arith_1 {h0 h1 h2 h3 h4 m0 m1 m2 m3 pad a0 a1 a2 a3 c1 c2 c3 c4 : Nat}
    (hh0 : (h0) / (2 ^ 32) = 0)
    (hh1 : (h1) / (2 ^ 32) = 0)
    (hh2 : (h2) / (2 ^ 32) = 0)
    (hh3 : (h3) / (2 ^ 32) = 0)
    (hm0 : (m0) / (2 ^ 32) = 0)
    (hm1 : (m1) / (2 ^ 32) = 0)
    (hm2 : (m2) / (2 ^ 32) = 0)
    (hm3 : (m3) / (2 ^ 32) = 0)
    (hpad : (pad) / (1 + 1) = 0)
    (hc : (5 * (h4 / 4)) / (2 ^ 32) = 0)
    (e0 : a0 + 2 ^ 32 * c1 = h0 + 5 * (h4 / 4) + m0)
    (e1 : a1 + 2 ^ 32 * c2 = h1 + c1 + m1)
    (e2 : a2 + 2 ^ 32 * c3 = h2 + c2 + m2)
    (e3 : a3 + 2 ^ 32 * c4 = h3 + c3 + m3) :
    (h4 % 4 + c4 + pad) / (6 + 1) = 0 := by
  have := VG.Proof.Poly1305.Limbs32.add_arith (h0 := h0) (h1 := h1) (h2 := h2) (h3 := h3) (h4 := h4) (m0 := m0) (m1 := m1) (m2 := m2) (m3 := m3) (pad := pad) (a0 := a0) (a1 := a1) (a2 := a2) (a3 := a3) (c1 := c1) (c2 := c2) (c3 := c3) (c4 := c4) (Nat.lt_of_div_eq_zero (by norm_num) hh0) (Nat.lt_of_div_eq_zero (by norm_num) hh1) (Nat.lt_of_div_eq_zero (by norm_num) hh2) (Nat.lt_of_div_eq_zero (by norm_num) hh3) (Nat.lt_of_div_eq_zero (by norm_num) hm0) (Nat.lt_of_div_eq_zero (by norm_num) hm1) (Nat.lt_of_div_eq_zero (by norm_num) hm2) (Nat.lt_of_div_eq_zero (by norm_num) hm3) (Nat.le_of_lt_succ (Nat.lt_of_div_eq_zero (by norm_num) hpad)) (Nat.lt_of_div_eq_zero (by norm_num) hc) e0 e1 e2 e3
  simp only [VG.Proof.Poly1305.Limbs32.val5, VG.Proof.Poly1305.Limbs32.key, VG.Proof.Poly1305.Limbs32.topMax] at this
  exact Nat.div_eq_of_lt (by omega)

theorem mul_arith_0 {a0 a1 a2 a3 a4 r0 q1 q2 q3 : Nat}
    (ha0 : (a0) / (2 ^ 32) = 0)
    (ha1 : (a1) / (2 ^ 32) = 0)
    (ha2 : (a2) / (2 ^ 32) = 0)
    (ha3 : (a3) / (2 ^ 32) = 0)
    (ha4 : (a4) / (6 + 1) = 0)
    (hr0 : (r0) / (2 ^ 28) = 0)
    (hq1 : (q1) / (2 ^ 26) = 0)
    (hq2 : (q2) / (2 ^ 26) = 0)
    (hq3 : (q3) / (2 ^ 26) = 0)
    {x0 x1 x2 x3 x4 xc1 xc2 xc3 xc4 : Nat}
    (ex0 : x0 + 2 ^ 32 * xc1 = a0 * r0 + 0 + 0)
    (ex1 : x1 + 2 ^ 32 * xc2 = a1 * r0 + a4 * (5 * q1) + xc1)
    (ex2 : x2 + 2 ^ 32 * xc3 = a2 * r0 + a4 * (5 * q2) + xc2)
    (ex3 : x3 + 2 ^ 32 * xc4 = a3 * r0 + a4 * (5 * q3) + xc3)
    (ex4 : x4 = (a4 * r0 + xc4) % 2 ^ 32)
    {y0 y1 y2 y3 y4 yc1 yc2 yc3 yc4 : Nat}
    (ey0 : y0 + 2 ^ 32 * yc1 = a3 * (5 * q1) + 0 + x0)
    (ey1 : y1 + 2 ^ 32 * yc2 = a0 * (4 * q1) + yc1 + x1)
    (ey2 : y2 + 2 ^ 32 * yc3 = a1 * (4 * q1) + yc2 + x2)
    (ey3 : y3 + 2 ^ 32 * yc4 = a2 * (4 * q1) + yc3 + x3)
    (ey4 : y4 = (x4 + yc4) % 2 ^ 32)
    {z0 z1 z2 z3 z4 zc1 zc2 zc3 zc4 : Nat}
    (ez0 : z0 + 2 ^ 32 * zc1 = a2 * (5 * q2) + 0 + y0)
    (ez1 : z1 + 2 ^ 32 * zc2 = a3 * (5 * q2) + zc1 + y1)
    (ez2 : z2 + 2 ^ 32 * zc3 = a0 * (4 * q2) + zc2 + y2)
    (ez3 : z3 + 2 ^ 32 * zc4 = a1 * (4 * q2) + zc3 + y3)
    (ez4 : z4 = (y4 + zc4) % 2 ^ 32)
    {w0 w1 w2 w3 w4 wc1 wc2 wc3 wc4 : Nat}
    (ew0 : w0 + 2 ^ 32 * wc1 = a1 * (5 * q3) + 0 + z0)
    (ew1 : w1 + 2 ^ 32 * wc2 = a2 * (5 * q3) + wc1 + z1)
    (ew2 : w2 + 2 ^ 32 * wc3 = a3 * (5 * q3) + wc2 + z2)
    (ew3 : w3 + 2 ^ 32 * wc4 = a0 * (4 * q3) + wc3 + z3)
    (ew4 : w4 = (z4 + wc4) % 2 ^ 32) :
    (w0 + 2 ^ 32 * w1 + 2 ^ 64 * w2 + 2 ^ 96 * w3 + 2 ^ 128 * w4) % P = ((a0 + 2 ^ 32 * a1 + 2 ^ 64 * a2 + 2 ^ 96 * a3 + 2 ^ 128 * a4) * (r0 + 2 ^ 32 * (4 * q1) + 2 ^ 64 * (4 * q2) + 2 ^ 96 * (4 * q3))) % P := by
  have := VG.Proof.Poly1305.Limbs32.mul_arith (a0 := a0) (a1 := a1) (a2 := a2) (a3 := a3) (a4 := a4) (r0 := r0) (q1 := q1) (q2 := q2) (q3 := q3) (x0 := x0) (x1 := x1) (x2 := x2) (x3 := x3) (x4 := x4) (xc1 := xc1) (xc2 := xc2) (xc3 := xc3) (xc4 := xc4) (y0 := y0) (y1 := y1) (y2 := y2) (y3 := y3) (y4 := y4) (yc1 := yc1) (yc2 := yc2) (yc3 := yc3) (yc4 := yc4) (z0 := z0) (z1 := z1) (z2 := z2) (z3 := z3) (z4 := z4) (zc1 := zc1) (zc2 := zc2) (zc3 := zc3) (zc4 := zc4) (w0 := w0) (w1 := w1) (w2 := w2) (w3 := w3) (w4 := w4) (wc1 := wc1) (wc2 := wc2) (wc3 := wc3) (wc4 := wc4) (Nat.lt_of_div_eq_zero (by norm_num) ha0) (Nat.lt_of_div_eq_zero (by norm_num) ha1) (Nat.lt_of_div_eq_zero (by norm_num) ha2) (Nat.lt_of_div_eq_zero (by norm_num) ha3) (Nat.le_of_lt_succ (Nat.lt_of_div_eq_zero (by norm_num) ha4)) (Nat.lt_of_div_eq_zero (by norm_num) hr0) (Nat.lt_of_div_eq_zero (by norm_num) hq1) (Nat.lt_of_div_eq_zero (by norm_num) hq2) (Nat.lt_of_div_eq_zero (by norm_num) hq3) ex0 ex1 ex2 ex3 ex4 ey0 ey1 ey2 ey3 ey4 ez0 ez1 ez2 ez3 ez4 ew0 ew1 ew2 ew3 ew4
  simp only [VG.Proof.Poly1305.Limbs32.val5, VG.Proof.Poly1305.Limbs32.key, VG.Proof.Poly1305.Limbs32.topMax] at this
  exact this.1

theorem mul_arith_1 {a0 a1 a2 a3 a4 r0 q1 q2 q3 : Nat}
    (ha0 : (a0) / (2 ^ 32) = 0)
    (ha1 : (a1) / (2 ^ 32) = 0)
    (ha2 : (a2) / (2 ^ 32) = 0)
    (ha3 : (a3) / (2 ^ 32) = 0)
    (ha4 : (a4) / (6 + 1) = 0)
    (hr0 : (r0) / (2 ^ 28) = 0)
    (hq1 : (q1) / (2 ^ 26) = 0)
    (hq2 : (q2) / (2 ^ 26) = 0)
    (hq3 : (q3) / (2 ^ 26) = 0)
    {x0 x1 x2 x3 x4 xc1 xc2 xc3 xc4 : Nat}
    (ex0 : x0 + 2 ^ 32 * xc1 = a0 * r0 + 0 + 0)
    (ex1 : x1 + 2 ^ 32 * xc2 = a1 * r0 + a4 * (5 * q1) + xc1)
    (ex2 : x2 + 2 ^ 32 * xc3 = a2 * r0 + a4 * (5 * q2) + xc2)
    (ex3 : x3 + 2 ^ 32 * xc4 = a3 * r0 + a4 * (5 * q3) + xc3)
    (ex4 : x4 = (a4 * r0 + xc4) % 2 ^ 32)
    {y0 y1 y2 y3 y4 yc1 yc2 yc3 yc4 : Nat}
    (ey0 : y0 + 2 ^ 32 * yc1 = a3 * (5 * q1) + 0 + x0)
    (ey1 : y1 + 2 ^ 32 * yc2 = a0 * (4 * q1) + yc1 + x1)
    (ey2 : y2 + 2 ^ 32 * yc3 = a1 * (4 * q1) + yc2 + x2)
    (ey3 : y3 + 2 ^ 32 * yc4 = a2 * (4 * q1) + yc3 + x3)
    (ey4 : y4 = (x4 + yc4) % 2 ^ 32)
    {z0 z1 z2 z3 z4 zc1 zc2 zc3 zc4 : Nat}
    (ez0 : z0 + 2 ^ 32 * zc1 = a2 * (5 * q2) + 0 + y0)
    (ez1 : z1 + 2 ^ 32 * zc2 = a3 * (5 * q2) + zc1 + y1)
    (ez2 : z2 + 2 ^ 32 * zc3 = a0 * (4 * q2) + zc2 + y2)
    (ez3 : z3 + 2 ^ 32 * zc4 = a1 * (4 * q2) + zc3 + y3)
    (ez4 : z4 = (y4 + zc4) % 2 ^ 32)
    {w0 w1 w2 w3 w4 wc1 wc2 wc3 wc4 : Nat}
    (ew0 : w0 + 2 ^ 32 * wc1 = a1 * (5 * q3) + 0 + z0)
    (ew1 : w1 + 2 ^ 32 * wc2 = a2 * (5 * q3) + wc1 + z1)
    (ew2 : w2 + 2 ^ 32 * wc3 = a3 * (5 * q3) + wc2 + z2)
    (ew3 : w3 + 2 ^ 32 * wc4 = a0 * (4 * q3) + wc3 + z3)
    (ew4 : w4 = (z4 + wc4) % 2 ^ 32) :
    (w4) / ((3 * 2 ^ 30)) = 0 := by
  have := VG.Proof.Poly1305.Limbs32.mul_arith (a0 := a0) (a1 := a1) (a2 := a2) (a3 := a3) (a4 := a4) (r0 := r0) (q1 := q1) (q2 := q2) (q3 := q3) (x0 := x0) (x1 := x1) (x2 := x2) (x3 := x3) (x4 := x4) (xc1 := xc1) (xc2 := xc2) (xc3 := xc3) (xc4 := xc4) (y0 := y0) (y1 := y1) (y2 := y2) (y3 := y3) (y4 := y4) (yc1 := yc1) (yc2 := yc2) (yc3 := yc3) (yc4 := yc4) (z0 := z0) (z1 := z1) (z2 := z2) (z3 := z3) (z4 := z4) (zc1 := zc1) (zc2 := zc2) (zc3 := zc3) (zc4 := zc4) (w0 := w0) (w1 := w1) (w2 := w2) (w3 := w3) (w4 := w4) (wc1 := wc1) (wc2 := wc2) (wc3 := wc3) (wc4 := wc4) (Nat.lt_of_div_eq_zero (by norm_num) ha0) (Nat.lt_of_div_eq_zero (by norm_num) ha1) (Nat.lt_of_div_eq_zero (by norm_num) ha2) (Nat.lt_of_div_eq_zero (by norm_num) ha3) (Nat.le_of_lt_succ (Nat.lt_of_div_eq_zero (by norm_num) ha4)) (Nat.lt_of_div_eq_zero (by norm_num) hr0) (Nat.lt_of_div_eq_zero (by norm_num) hq1) (Nat.lt_of_div_eq_zero (by norm_num) hq2) (Nat.lt_of_div_eq_zero (by norm_num) hq3) ex0 ex1 ex2 ex3 ex4 ey0 ey1 ey2 ey3 ey4 ez0 ez1 ez2 ez3 ez4 ew0 ew1 ew2 ew3 ew4
  simp only [VG.Proof.Poly1305.Limbs32.val5, VG.Proof.Poly1305.Limbs32.key, VG.Proof.Poly1305.Limbs32.topMax] at this
  exact Nat.div_eq_of_lt (by omega)

theorem reduce_arith_0 {h0 h1 h2 h3 h4 x0 x1 x2 x3 c1 c2 c3 c4 y0 y1 y2 y3 e1 e2 e3 e4 w0 w1 w2 w3 k1 k2 k3 k4 : Nat}
    (hh0 : (h0) / (2 ^ 32) = 0)
    (hh1 : (h1) / (2 ^ 32) = 0)
    (hh2 : (h2) / (2 ^ 32) = 0)
    (hh3 : (h3) / (2 ^ 32) = 0)
    (hc : (5 * (h4 / 4)) / (2 ^ 32) = 0)
    (hx0 : (x0) / (2 ^ 32) = 0)
    (hx1 : (x1) / (2 ^ 32) = 0)
    (hx2 : (x2) / (2 ^ 32) = 0)
    (hx3 : (x3) / (2 ^ 32) = 0)
    (hy0 : (y0) / (2 ^ 32) = 0)
    (hy1 : (y1) / (2 ^ 32) = 0)
    (hy2 : (y2) / (2 ^ 32) = 0)
    (hy3 : (y3) / (2 ^ 32) = 0)
    (hw0 : (w0) / (2 ^ 32) = 0)
    (hw1 : (w1) / (2 ^ 32) = 0)
    (hw2 : (w2) / (2 ^ 32) = 0)
    (hw3 : (w3) / (2 ^ 32) = 0)
    (ex0 : x0 + 2 ^ 32 * c1 = 5 * (h4 / 4) + h0)
    (ex1 : x1 + 2 ^ 32 * c2 = c1 + h1)
    (ex2 : x2 + 2 ^ 32 * c3 = c2 + h2)
    (ex3 : x3 + 2 ^ 32 * c4 = c3 + h3)
    (ey0 : y0 + 2 ^ 32 * e1 = 5 + x0)
    (ey1 : y1 + 2 ^ 32 * e2 = e1 + x1)
    (ey2 : y2 + 2 ^ 32 * e3 = e2 + x2)
    (ey3 : y3 + 2 ^ 32 * e4 = e3 + x3)
    (ew0 : w0 + 2 ^ 32 * k1 = 5 * ((e4 + (h4 % 4 + c4)) / 4) + x0)
    (ew1 : w1 + 2 ^ 32 * k2 = k1 + x1)
    (ew2 : w2 + 2 ^ 32 * k3 = k2 + x2)
    (ew3 : w3 + 2 ^ 32 * k4 = k3 + x3) :
    (w0 + 2 ^ 32 * w1 + 2 ^ 64 * w2 + 2 ^ 96 * w3 + 2 ^ 128 * ((h4 % 4 + c4 + k4) % 4)) = (h0 + 2 ^ 32 * h1 + 2 ^ 64 * h2 + 2 ^ 96 * h3 + 2 ^ 128 * h4) % P := by
  have := VG.Proof.Poly1305.Limbs32.reduce_arith (h0 := h0) (h1 := h1) (h2 := h2) (h3 := h3) (h4 := h4) (x0 := x0) (x1 := x1) (x2 := x2) (x3 := x3) (c1 := c1) (c2 := c2) (c3 := c3) (c4 := c4) (y0 := y0) (y1 := y1) (y2 := y2) (y3 := y3) (e1 := e1) (e2 := e2) (e3 := e3) (e4 := e4) (w0 := w0) (w1 := w1) (w2 := w2) (w3 := w3) (k1 := k1) (k2 := k2) (k3 := k3) (k4 := k4) (Nat.lt_of_div_eq_zero (by norm_num) hh0) (Nat.lt_of_div_eq_zero (by norm_num) hh1) (Nat.lt_of_div_eq_zero (by norm_num) hh2) (Nat.lt_of_div_eq_zero (by norm_num) hh3) (Nat.lt_of_div_eq_zero (by norm_num) hc) (Nat.lt_of_div_eq_zero (by norm_num) hx0) (Nat.lt_of_div_eq_zero (by norm_num) hx1) (Nat.lt_of_div_eq_zero (by norm_num) hx2) (Nat.lt_of_div_eq_zero (by norm_num) hx3) (Nat.lt_of_div_eq_zero (by norm_num) hy0) (Nat.lt_of_div_eq_zero (by norm_num) hy1) (Nat.lt_of_div_eq_zero (by norm_num) hy2) (Nat.lt_of_div_eq_zero (by norm_num) hy3) (Nat.lt_of_div_eq_zero (by norm_num) hw0) (Nat.lt_of_div_eq_zero (by norm_num) hw1) (Nat.lt_of_div_eq_zero (by norm_num) hw2) (Nat.lt_of_div_eq_zero (by norm_num) hw3) ex0 ex1 ex2 ex3 ey0 ey1 ey2 ey3 ew0 ew1 ew2 ew3
  simp only [VG.Proof.Poly1305.Limbs32.val5, VG.Proof.Poly1305.Limbs32.key, VG.Proof.Poly1305.Limbs32.topMax] at this
  exact this

theorem sum_arith_0 {w0 w1 w2 w3 w4 s0 s1 s2 s3 t0 t1 t2 t3 c1 c2 c3 c4 : Nat}
    (ht0 : (t0) / (2 ^ 32) = 0)
    (ht1 : (t1) / (2 ^ 32) = 0)
    (ht2 : (t2) / (2 ^ 32) = 0)
    (ht3 : (t3) / (2 ^ 32) = 0)
    (e0 : t0 + 2 ^ 32 * c1 = s0 + w0)
    (e1 : t1 + 2 ^ 32 * c2 = s1 + c1 + w1)
    (e2 : t2 + 2 ^ 32 * c3 = s2 + c2 + w2)
    (e3 : t3 + 2 ^ 32 * c4 = s3 + c3 + w3) :
    t0 + 2 ^ 32 * t1 + 2 ^ 64 * t2 + 2 ^ 96 * t3 = ((w0 + 2 ^ 32 * w1 + 2 ^ 64 * w2 + 2 ^ 96 * w3 + 2 ^ 128 * w4) + (s0 + 2 ^ 32 * s1 + 2 ^ 64 * s2 + 2 ^ 96 * s3)) % 2 ^ 128 := by
  have := VG.Proof.Poly1305.Limbs32.sum_arith (w0 := w0) (w1 := w1) (w2 := w2) (w3 := w3) (w4 := w4) (s0 := s0) (s1 := s1) (s2 := s2) (s3 := s3) (t0 := t0) (t1 := t1) (t2 := t2) (t3 := t3) (c1 := c1) (c2 := c2) (c3 := c3) (c4 := c4) (Nat.lt_of_div_eq_zero (by norm_num) ht0) (Nat.lt_of_div_eq_zero (by norm_num) ht1) (Nat.lt_of_div_eq_zero (by norm_num) ht2) (Nat.lt_of_div_eq_zero (by norm_num) ht3) e0 e1 e2 e3
  simp only [VG.Proof.Poly1305.Limbs32.val5, VG.Proof.Poly1305.Limbs32.key, VG.Proof.Poly1305.Limbs32.topMax] at this
  exact this

end NetPoly
