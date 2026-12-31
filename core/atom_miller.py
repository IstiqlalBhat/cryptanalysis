"""Symbolic-cancellation Miller engine v2 — GRAMMAR-CORRECT sequential chain.
Sequence: f_j = f_{j-1} * l_{(j-1)P,P} / v_{jP}; the operand is ALWAYS P.
Only cases: initial tangent (j=2), general chords, terminal antipode vertical.
2-torsion special-casing is a BINARY-LADDER concept and DOES NOT EXIST HERE.
"""
import math, random, sys
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1] / 'core'))
from lab_ec import EC
from pair_lib import F2, E2, f2pow

def _norm_atom(a, b, c):
    if isinstance(a, int): a = F2(a)
    if isinstance(b, int): b = F2(b)
    if isinstance(c, int): c = F2(c)
    if a.is0() and b.is0(): return None
    if not b.is0():
        ib = b.inv()
        return (a*ib, F2(1), c*ib)
    ia = a.inv()
    return (F2(1), F2(0), c*ia)

class AtomCollector:
    def __init__(s): s.atoms = {}
    def add_line(s, lam, Bx, By):
        # l(X) = (Xy - By) - lam*(Xx - Bx)
        a = F2(-lam.r, -lam.i); b = F2(1); c = lam*F2(Bx,0) - F2(By,0)
        k = _norm_atom(a, b, c)
        if k: s.atoms[k] = s.atoms.get(k, 0) + 1
    def add_vertical(s, xv, exp=1):
        k = _norm_atom(F2(1), F2(0), F2(-xv, 0))
        if k: s.atoms[k] = s.atoms.get(k, 0) + exp
    def reduced_atoms(s):
        return [(k, e) for k, e in s.atoms.items() if e != 0]
    def evaluate(s, X):
        v = F2(1)
        for (a, b, c), e in s.reduced_atoms():
            val = a*X[0] + b*X[1] + c
            if val.is0(): return F2(0)
            if e > 0:
                for _ in range(e): v = v*val
            else:
                iv = val.inv()
                for _ in range(-e): v = v*iv
        return v

def miller_atoms(E, N, P_int):
    """atoms of f_{N,P} along sequential chain; curve y^2=x^3+a x+b (a from E)."""
    ac = AtomCollector()
    T = P_int
    pp = E.p
    for j in range(2, N+1):
        x1, y1 = T
        Px, Py = P_int
        if j == 2:
            lam = (3*x1*x1 + E.a) * pow(2*y1, -1, pp) % pp
        else:
            dx = (Px - x1) % pp
            if dx == 0:
                # terminal: T = -P, chord is vertical, T+P = O
                ac.add_vertical(x1, exp=+1)
                return ac
            lam = (Py - y1) * pow(dx, -1, pp) % pp
        ac.add_line(F2(lam), x1, y1)
        nxt = E.add(T, P_int)
        if nxt is not None:
            ac.add_vertical(nxt[0], exp=-1); T = nxt   # v sits in DENOMINATOR
        else:
            return ac
    return ac

def miller_eval_nums(E, N, P_int, X):
    """numeric twin (num, den) with the SAME corrected grammar."""
    num, den = F2(1), F2(1)
    T = P_int
    pp = E.p
    for j in range(2, N+1):
        x1, y1 = T
        Px, Py = P_int
        if j == 2:
            lam = (3*x1*x1 + E.a) * pow(2*y1, -1, pp) % pp
        else:
            dx = (Px - x1) % pp
            if dx == 0:
                num = num*(X[0] - F2(x1))
                return num, den
            lam = (Py - y1) * pow(dx, -1, pp) % pp
        l = (X[1] - F2(y1)) - F2(lam)*(X[0] - F2(x1))
        nxt = E.add(T, P_int)
        if nxt is not None:
            num = num*l; den = den*(X[0] - F2(nxt[0])); T = nxt
        else:
            num = num*l
            return num, den
    return num, den
