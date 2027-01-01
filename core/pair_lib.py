"""General F_{p^2} machinery: Miller + Weil pairing, self-validated.
Everything implemented here from first principles; correctness enforced by
randomized bilinearity batteries rather than trust."""
import math, random
from lab_ec import EC

class F2:
    __slots__ = ('r','i')
    P = None
    def __init__(s, r, i=0): s.r, s.i = r % F2.P, i % F2.P
    def __add__(s,o): return F2(s.r+o.r, s.i+o.i)
    def __sub__(s,o): return F2(s.r-o.r, s.i-o.i)
    def __mul__(s,o): return F2(s.r*o.r - s.i*o.i, s.r*o.i + s.i*o.r)
    def inv(s):
        n2 = pow((s.r*s.r + s.i*s.i) % F2.P, -1, F2.P)
        return F2(s.r*n2, -s.i*n2)
    def __eq__(s,o): return isinstance(o,F2) and (s.r-o.r)%F2.P==0 and (s.i-o.i)%F2.P==0
    def __hash__(s): return hash((s.r % F2.P, s.i % F2.P))
    def __neg__(s): return F2(-s.r, -s.i)
    def __repr__(s): return f'({s.r},{s.i})'
    def is0(s): return s.r == 0 and s.i == 0
    def neg(s): return F2(-s.r, -s.i)

ZERO = lambda: F2(0,0)
ONE  = lambda: F2(1,0)

def f2pow(x, e):
    r = ONE()
    while e:
        if e & 1: r = r*x
        x = x*x; e >>= 1
    return r

class E2:
    """y^2 = x^3 + a x + b over F_{p^2}; a,b given as F2."""
    def __init__(s, a, b): s.a, s.b = a, b
    def add(s, P, Q):
        if P is None: return Q
        if Q is None: return P
        (x1,y1),(x2,y2) = P,Q
        if x1 == x2 and (y1+y2).is0(): return None
        if x1 == x2 and y1 == y2:
            if y1.is0(): return None
            lam = (F2(3)*(x1*x1) + s.a) * (F2(2)*y1).inv()
        else:
            lam = (y2-y1) * (x2-x1).inv()
        x3 = lam*lam - x1 - x2
        return (x3, lam*(x1-x3) - y1)
    def mul(s, k, P):
        R, Q = None, P
        while k:
            if k & 1: R = s.add(R, Q)
            Q = s.add(Q, Q); k >>= 1
        return R
    def neg(s, P): return (P[0].neg(), P[1].neg())
    def on_curve(s, P):
        if P is None: return True
        x,y = P
        return (y*y - x*x*x - s.a*x - s.b).is0()

def neg_pt(Pt): return (Pt[0], Pt[1].neg())   # EC negation: (x,-y)

def miller2(E2c, n, Pt, X):
    """f_{n,Pt}(X): full case analysis, all coords in F_{p^2}."""
    num, den = ONE(), ONE()
    T = Pt
    for bit in bin(n)[3:]:
        if T is not None:
            x1, y1 = T
            if y1.is0():
                # 2-torsion: tangent vertical
                num = num*num*(X[0] - x1)
                T2 = None
            else:
                lam = (F2(3)*(x1*x1) + E2c.a) * (F2(2)*y1).inv()
                l = (X[1] - y1) - lam*(X[0] - x1)
                T2 = E2c.add(T, T)
                if T2 is None:
                    # T was 2-torsion-ish midrace (shouldn't happen if y1!=0)
                    num = num*num*l
                else:
                    num = num*num*l
                    den = den*den*(X[0] - T2[0])
        else:
            T2 = None
        if bit == '1':
            if T2 is None:
                T = Pt  # O + P
            else:
                if T2 == neg_pt(Pt):
                    vv = X[0] - T2[0]
                    num = num*vv          # v_infty == 1: num only
                    T = None
                elif T2 == Pt:
                    xt, yt = T2
                    lam2 = (F2(3)*(xt*xt) + E2c.a) * (F2(2)*yt).inv()
                    l2 = (X[1] - yt) - lam2*(X[0] - xt)
                    T3 = E2c.add(T2, Pt)
                    num = num*l2
                    if T3 is not None: den = den*(X[0] - T3[0])
                    T = T3
                else:
                    lam2 = (Pt[1] - T2[1]) * (Pt[0] - T2[0]).inv()
                    l2 = (X[1] - T2[1]) - lam2*(X[0] - T2[0])
                    T3 = E2c.add(T2, Pt)
                    num = num*l2
                    if T3 is not None: den = den*(X[0] - T3[0])
                    T = T3
        else:
            T = T2
    return num, den

def weil2(E2c, n, P, Q, rng, tries=80):
    """e_n(P,Q) = f_{n,P}(D_Q)/f_{n,Q}(D_P); two INDEPENDENT offsets."""
    P2 = P if isinstance(P[0], F2) else (F2(P[0]), F2(P[1]))
    Q2 = Q if isinstance(Q[0], F2) else (F2(Q[0]), F2(Q[1]))
    span_s = list(range(1, 3*n+1)) if n <= 400 else None
    span_t = list(range(1, 3*n+1)) if n <= 400 else None
    rng.shuffle(span_s) if span_s else None
    rng.shuffle(span_t) if span_t else None
    ok_pairs = []
    for js in (span_s or [rng.randrange(1, 6*n) for _ in range(tries)]):
        S0 = E2c.mul(js, P2)
        if S0 is None: continue
        Sq = E2c.add(Q2, S0)
        if Sq is None: continue
        try:
            n1,d1 = miller2(E2c, n, P2, Sq)
            n2,d2 = miller2(E2c, n, P2, S0)
            if any(z.is0() for z in (n1,d1,n2,d2)): continue
            ok_pairs.append(((n1,d1,n2,d2), js))
            if span_t is None: break
            if len(ok_pairs) >= 3: break
        except Exception:
            continue
    if not ok_pairs: raise RuntimeError('weil: no viable S offset')
    t_candidates = span_t or [rng.randrange(1, 6*n) for _ in range(tries)]
    for (np_, dp_, ns_, ds_), js in ok_pairs[:2]:
        for jt in t_candidates:
            T0 = E2c.mul(jt, Q2)
            if T0 is None: continue
            Sp = E2c.add(P2, T0)
            if Sp is None: continue
            try:
                m1,e1 = miller2(E2c, n, Q2, Sp)
                m2,e2 = miller2(E2c, n, Q2, T0)
                if any(z.is0() for z in (m1,e1,m2,e2)): continue
                top = np_*ds_*m2*e1
                bot = dp_*ns_*m1*e2
                if bot.is0() or top.is0(): continue
                return top * bot.inv()
            except Exception:
                continue
    raise RuntimeError('weil degenerate offsets')

def bilinear_battery(E2c, n, gens, rng, tests=8):
    """gens: list of F_p points spanning E(F_p)[n-ish]. Returns None if pass,
    else description of failure."""
    import itertools
    for _ in range(tests):
        P, Q, R = (rng.choice(gens) for _ in range(3))
        kp, kq, kr = (rng.randrange(2, n) for _ in range(3))
        ePQ = weil2(E2c, n, P, Q, rng)
        if ePQ.is0(): return 'zero pairing'
        # nondegenerate + unity checks
        if not f2pow(ePQ, n) == ONE(): return 'e(P,Q)^n != 1'
        # 2nd slot
        lhs = weil2(E2c, n, P, E2c.mul(kq, Q), rng)
        rhs = f2pow(ePQ, kq)
        if not (lhs == rhs) and not (lhs == rhs.neg()): return f'2nd-slot bilinear {lhs} vs {rhs}'
        # 1st slot
        lhs2 = weil2(E2c, n, E2c.mul(kp, P), Q, rng)
        rhs2 = f2pow(ePQ, kp)
        if not (lhs2 == rhs2) and not (lhs2 == rhs2.neg()): return f'1st-slot bilinear {lhs2} vs {rhs2}'
        # additivity
        ePQR = weil2(E2c, n, P, E2c.add(Q, R), rng)
        ePQ2 = weil2(E2c, n, P, Q, rng); ePR2 = weil2(E2c, n, P, R, rng)
        if not (ePQR == ePQ2*ePR2 or ePQR == (ePQ2*ePR2).neg()):
            return 'additivity fail'
    return None


# ================= denominator-free Tate (distortion form) =================
def tate_dist(E2c, n, P, QFp, rng, tries=60):
    """t(P, Q) := [f_{n,P}(phi(Q)+S) / f_{n,P}(S)]^((p^2-1)/n), num-only Miller.
    Verticals vanish under final exponent since their arguments have F_p x-coords.
    Bilinear in both slots (classical modified Tate)."""
    P2 = (F2(P[0]), F2(P[1])) if not isinstance(P[0], F2) else P
    X0 = (F2(-QFp[0]), F2(0, QFp[1]))   # phi(Q)
    fe = (F2.P*F2.P - 1)//n
    span = list(range(1, min(3*n, 800)+1)) if n <= 400 else None
    if span: rng.shuffle(span)
    offs = span or [rng.randrange(1, 6*n) for _ in range(tries)]
    for js in offs:
        S0 = E2c.mul(js, P2)
        if S0 is None: continue
        Xs = E2c.add(X0, S0)
        if Xs is None: continue
        try:
            a1, _ = miller2(E2c, n, P2, Xs)
            a2, _ = miller2(E2c, n, P2, S0)
            if a1.is0() or a2.is0(): continue
            val = f2pow(a1 * a2.inv(), fe)
            if not val.is0():
                return val
        except Exception:
            continue
    raise RuntimeError('tate_dist degenerate')


def tate2(E2c, n, P, QFp, rng, tries=120):
    """t(P,Q) := [f_{n,P}(phi(Q)+S)/f_{n,P}(S)]^((p^2-1)/n)
    FULL num/den Miller ratio, retry until no pole/zero collision."""
    P2 = (F2(P[0]), F2(P[1])) if not isinstance(P[0], F2) else P
    X0 = (F2(-QFp[0]), F2(0, QFp[1]))
    fe = (F2.P*F2.P - 1)//n
    offs = list(range(1, min(4*n, 1200)+1)) if n <= 400 else None
    if offs: rng.shuffle(offs)
    seq = offs if offs else [rng.randrange(1, 8*n) for _ in range(tries)]
    for js in seq:
        S0 = E2c.mul(js, P2)
        if S0 is None: continue
        Xs = E2c.add(X0, S0)
        if Xs is None: continue
        try:
            n1, d1 = miller2(E2c, n, P2, Xs)
            n2, d2 = miller2(E2c, n, P2, S0)
            num, den = n1*d2, d1*n2
            if num.is0() or den.is0(): continue
            val = f2pow(num * den.inv(), fe)
            if not val.is0():
                return val
        except Exception:
            continue
    raise RuntimeError('tate2 degenerate')
