"""SMART ATTACK on anomalous curves (#E(F_p) = p) — polynomial-time ECDLP break.

Theory (Smart 1999 / Satoh-Araki / Semaev): for anomalous E, the p-descent
map  alpha(T) = z([p] T~)  (T~ = integral p-adic lift, [p] = padic group mult)
lands in the formal group E_1 with z = -x/y of valuation exactly 1; the formal
log ratio gives  k = alpha(Q) * alpha(P)^{-1}  (mod p).
Corrections are +O(p) and vanish in the ratio => plain z-ratio suffices.

Implementation: minimal Q_p arithmetic (fractions mod p^K, capped negative
valuations), full case-aware affine group law over p-adics.
"""
import math, time
from fractions import Fraction

class Padic:
    """Element of Q_p stored as (unit: int mod p^K, val: int), K p-adic digits.
    Exact-enough for the descent: all values have bounded depth."""
    K = 30           # class-level precision (p-adic digits); see RESULTS: precision cliff mapped
    p = None

    def __init__(s, unit, val):
        p = Padic.p
        unit %= p**Padic.K
        # normalize: peel p factors while unit divisible and val < cap
        if unit == 0:
            s.u, s.v = 0, 99
            return
        while unit % p == 0 and val < 50:
            unit //= p; val += 1
        s.u, s.v = unit, val

    @staticmethod
    def frac(fr):
        """Fraction/int -> Padic."""
        p = Padic.p
        n, d = fr.numerator, fr.denominator
        vn = vd = 0
        while n % p == 0 and n: n //= p; vn += 1
        while d % p == 0 and d: d //= p; vd += 1
        assert d % p != 0, f"denominator too deep: {fr}"
        # unit = (n/d) mod p^K computed via inverse of d-part
        u = (n % p**Padic.K) * pow(d % p**Padic.K, -1, p**Padic.K) % p**Padic.K
        return Padic(u, vn - vd)

    @staticmethod
    def ival(v):
        return Padic.frac(Fraction(v))

    def is0(s): return s.u == 0

    def __rmul__(s, other): return s * Padic.ival(other)
    def __radd__(s, other): return s + Padic.ival(other)

    def __add__(s, o):
        p, K, pe = Padic.p, Padic.K, Padic.p**Padic.K
        # align valuations
        va, vb = s.v, o.v
        ua, ub = s.u, o.u
        if s.is0(): return Padic(o.u, o.v)
        if o.is0(): return Padic(s.u, s.v)
        if va < vb:
            shift = vb - va
            if shift > K: return Padic(s.u, va)
            ub2 = (ub * pow(p, shift, pe)) % pe
            return Padic(ua + ub2, va)
        else:
            shift = va - vb
            if shift > K: return Padic(o.u, vb)
            ua2 = (ua * pow(p, shift, pe)) % pe
            return Padic(ua2 + ub, vb)

    def __sub__(s, o): return s + (-o)

    def __neg__(s): return Padic((-s.u) % Padic.p**Padic.K, s.v)

    def __mul__(s, o):
        pe = Padic.p**Padic.K
        if s.is0() or o.is0(): return Padic(0, 99)
        v = s.v + o.v
        if v > 50: return Padic(0, 99)
        return Padic(s.u * o.u, v)

    def inv(s):
        pe = Padic.p**Padic.K
        assert not s.is0(), "inverse of zero"
        assert s.v > -60, "valuation too negative to invert in precision"
        ui = pow(s.u, -1, pe)
        return Padic(ui, -s.v)

    def __eq__(s, o):
        if s.is0() or o.is0(): return s.is0() and o.is0()
        d = s - o
        return d.u == 0 or d.v >= Padic.K  # equal to working precision

    def __repr__(s):
        return f"[{s.u}@{s.v}]"


class PadicCurve:
    """y^2 = x^3 + a x + b over Q_p; points (Padic, Padic) or None = O."""
    def __init__(s, a, b):
        s.a, s.b = a, b

    def add(s, P, Q):
        if P is None: return Q
        if Q is None: return P
        p = Padic.p
        (x1,y1),(x2,y2) = P,Q
        if (x1 - x2).u == 0 and (x1 - x2).v >= Padic.K - 1 and (y1 - y2).u == 0 and (y1-y2).v >= Padic.K-1:
            # same point: tangent
            dy = y1 + y1
            if dy.is0() or dy.v > 40:
                return None
            lam = (3*x1*x1 + s.a) * dy.inv()
        elif (x1 - x2).u == 0 and (x1 - x2).v >= Padic.K - 1:
            # same x, not same y: antipodes -> O
            return None
        else:
            lam = (y2 - y1) * (x2 - x1).inv()
        x3 = lam*lam - x1 - x2
        y3 = lam*(x1 - x3) - y1
        return (x3, y3)

    def mul(s, k, P):
        R, Q = None, P
        while k:
            if k & 1: R = s.add(R, Q)
            Q = s.add(Q, Q); k >>= 1
        return R

def smart_alpha(curve, T_padic, p):
    """alpha(T) = u-component of z([p]T~), z = -x/y (valuation exactly 1)."""
    R = curve.mul(p, T_padic)
    assert R is not None, "[p]lift unexpectedly O (not anomalous?)"
    x, y = R
    z = (-x) * y.inv()
    assert z.v == 1, f"z valuation {z.v} != 1 (not anomalous?)"
    return z.u % p      # u-part: k-carrying residue

def smart_attack(p, a, b, P, Q):
    """recover k in Q = [k]P on anomalous E/F_p. Returns k mod p."""
    Padic.p = p
    pa, pb = Padic.ival(a), Padic.ival(b)
    curve = PadicCurve(pa, pb)
    Pt = (Padic.ival(P[0]), Padic.ival(P[1]))
    Qt = (Padic.ival(Q[0]), Padic.ival(Q[1]))
    ap = smart_alpha(curve, Pt, p)
    aq = smart_alpha(curve, Qt, p)
    assert ap % p != 0, "alpha(P) ~ 0: degenerate lift choice"
    return (aq * pow(ap, -1, p)) % p

# ------------- self-test on hunted anomalous curves -------------
if __name__ == '__main__':
    import json, random, sys
    sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1] / 'core'))
    from lab_ec import EC

    reg = json.load(open(__import__('pathlib').Path(__file__).parent.parent / 'anomalous_curves.json'))
    rng = random.Random(42)
    print('='*66)
    print('SMART ATTACK — POLYNOMIAL-TIME ECDLP BREAK ON ANOMALOUS CURVES')
    for key, c in sorted(reg.items()):
        p, a, b, G = c['p'], c['a'], c['b'], tuple(c['G'])
        E = EC(p, a, b)
        # verify #E = p claim quickly via count (small p only)
        if p < 10**6:
            cnt = 1
            for x in range(p):
                v = (x*x*x + a*x + b) % p
                if v == 0: cnt += 1
                elif pow(v, (p-1)//2, p) == 1: cnt += 2
            assert cnt == p, f"#E mismatch on {key}"
        for trial in range(3):
            k = rng.randrange(2, p)
            Q = E.mul(k, G)
            t0 = time.time()
            kh = smart_attack(p, a, b, G, Q)
            dt = time.time()-t0
            ok = (kh == k % p) and E.mul(kh, G) == Q
            print(f'{key}: p={p:6d} trial{k}: recovered {kh} (truth {k}) '
                  f'| pubkey OK: {ok} | {dt*1000:6.1f} ms')
            assert ok
    print()
    print('ANOMALOUS CLASS: TOTAL CRYPTANALYSIS VERIFIED (polynomial time).')
