# NetPoly.lean, second form: only equations of + * ^ / % on ℕ. A hypothesis `x < c` is `x / c = 0`,
# `x ≤ c` is `x / (c + 1) = 0`; each conjunct of a conclusion is its own theorem, `≤`/`<` as above.
import re, sys
src = open(sys.argv[1]).read()
def args(s, i, n):
    out = []
    for _ in range(n):
        while s[i] == ' ': i += 1
        if s[i] == '(':
            d, j = 0, i
            while True:
                d += {'(':1, ')':-1}.get(s[j], 0); j += 1
                if d == 0: break
            out.append(s[i:j]); i = j
        else:
            m = re.match(r'[A-Za-z_][A-Za-z0-9_\']*', s[i:]); out.append(m.group(0)); i += len(m.group(0))
    return out, i

def expand(s):
    for name, n, f in [('val5', 5, lambda a: f"({a[0]} + 2 ^ 32 * {a[1]} + 2 ^ 64 * {a[2]} + 2 ^ 96 * {a[3]} + 2 ^ 128 * {a[4]})"),
                       ('key', 4, lambda a: f"({a[0]} + 2 ^ 32 * (4 * {a[1]}) + 2 ^ 64 * (4 * {a[2]}) + 2 ^ 96 * (4 * {a[3]}))")]:
        while True:
            m = re.search(r'\b' + name + r' ', s)
            if not m: break
            a, j = args(s, m.end(), n)
            s = s[:m.start()] + f(a) + s[j:]
    return s.replace('topMax', '(3 * 2 ^ 30)')

def split_top(s, sep):
    parts, d, cur, i = [], 0, '', 0
    while i < len(s):
        c = s[i]
        if c in '([{': d += 1
        if c in ')]}': d -= 1
        if d == 0 and s.startswith(sep, i):
            parts.append(cur); cur = ''; i += len(sep); continue
        cur += c; i += 1
    return parts + [cur]

def as_eq(rel):
    rel = rel.strip()
    for op, f in [('≤', lambda a, b: f'({a}) / ({b} + 1) = 0'), ('<', lambda a, b: f'({a}) / ({b}) = 0')]:
        ps = split_top(rel, f' {op} ')
        if len(ps) == 2: return f(ps[0].strip(), ps[1].strip()), op
    return rel, '='

V = 'VG.Proof.Poly1305.Limbs32'
out = ['module', '', 'public import VerifiedGarbage.Proof.Poly1305.Limbs32', 'public import Mathlib.Tactic.NormNum', 'public section', '', 'set_option linter.unusedSimpArgs false', '',
       "/-! Limbs32's lemmas for translation to AnTT, written for net: `val5`, `key` and `topMax`",
       'written out, each inequality `x < c` as `x / c = 0` (`x ≤ c` as `x / (c + 1) = 0`), and each',
       'conjunct of a conclusion its own theorem. Each is proved by the original. -/', '',
       'namespace NetPoly', 'open VG.Spec.Poly1305 (P)', '']
for name in ['add_arith', 'mul_arith', 'reduce_arith', 'sum_arith']:
    m = re.search(r'^theorem ' + name + r' (.*?) := by', src, re.S | re.M)
    head, concl = m.group(1).rsplit(') :', 1)
    head = expand(head + ')'); concl = ' '.join(expand(concl).split())
    binders = []
    i = 0
    while i < len(head):
        if head[i] in '({':
            close = {'(':')','{':'}'}[head[i]]; d, j = 0, i
            while True:
                if head[j] in '({': d += 1
                if head[j] in ')}': d -= 1
                j += 1
                if d == 0: break
            g = head[i:j]
            if g[0] == '{': binders.append((g, '', ''))
            else:
                nm, ty = g[1:-1].split(' : ', 1); binders.append((g, nm.strip(), ty))
            i = j
        else: i += 1
    newhead, conv = [], []
    for whole, hn, ty in binders:
        if not hn: newhead.append(whole); continue
        eq, op = as_eq(ty)
        newhead.append(f'({hn} : {eq})')
        if op == '<': conv.append(f'(Nat.lt_of_div_eq_zero (by norm_num) {hn})')
        elif op == '≤': conv.append(f'(Nat.le_of_lt_succ (Nat.lt_of_div_eq_zero (by norm_num) {hn}))')
        else: conv.append(hn)
    imps = ' '.join(f'({v} := {v})' for whole, hn, ty in binders if not hn for v in whole.strip('{}').split(':')[0].split())
    parts = split_top(concl.strip(), ' ∧ ')
    for k, part in enumerate(parts):
        eq, op = as_eq(part)
        sel = '' if len(parts) == 1 else ('.1' if k == 0 else '.2')
        fin = f'exact this{sel}' if op == '=' else 'exact Nat.div_eq_of_lt (by omega)'
        out.append(f'theorem {name}_{k} ' + '\n    '.join(newhead) + f' :\n    {eq} := by\n'
                   f'  have := {V}.{name} {imps} ' + ' '.join(conv) + '\n'
                   f'  simp only [{V}.val5, {V}.key, {V}.topMax] at this\n  {fin}\n')
out.append('end NetPoly')
open(sys.argv[2], 'w').write('\n'.join(out) + '\n')
