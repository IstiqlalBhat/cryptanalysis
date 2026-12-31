"""RESCUED Miller chain — final weapon.
Numeric sequential-chain f_{N,P} with L'Hopital rescues at every removable
contact, giving finite nonzero values everywhere off div-supp(f)={P,O}.
Chain grammar (SEQUENTIAL, operand always P):
  j=2: tangent at P; j>2: chord; terminal: antipode-vertical into num; verticals in den.
Rescues:
  chord-zero at X:  value := y'(X) - lambda           (simple contact)
  tangent-zero at P: value := (3x0 - lam^2)/(2 y0)    (double contact, 2nd-order coeff)
  vertical-zero:    value := 1
"""
import math, random, sys
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1] / 'core'))
from lab_ec import EC
from pair_lib import F2, E2, f2pow

def rescued_f(E, N, P_int, X):
    """f_{N,P}(X) with rescues. X = (F2,F2) on E(F_{p^2}). P full order N on E/F_p (a,b).
    Returns F2 value or raises RescueDead for genuine support collisions."""
    pp = E.p
    a, b = E.a % pp, E.b % pp
    num = F2(1); den = F2(1)
    xX, yX = X
    T = P_int
    for j in range(2, N+1):
        if T is None:
            T = P_int; continue
        x1, y1 = T
        Px, Py = P_int
        if j == 2:
            lam = (3*x1*x1 + a) * pow(2*y1, -1, pp) % pp
            tan_case = True
        else:
            dx = (Px - x1) % pp
            if dx == 0:
                # terminal vertical chord, INTO NUM, rescue val 1 if contact
                # contact iff X.x == x1  (X on the vertical through P)
                if xX == F2(x1):
                    # vertical vs X: order of contact: X = ±P on-curve...
                    # ratio rescue = 1
                    pass  # multiply by rescued value 1
                else:
                    num = num*(xX - F2(x1))
                T = None
                continue
            lam = (Py - y1) * pow(dx, -1, pp) % pp
            tan_case = False
        # line factor l(X) = (yX - y1) - lam*(xX - x1)
        lv = (yX - F2(y1)) - F2(lam)*(xX - F2(x1))
        nxt = E.add(T, P_int)
        if tan_case:
            if lv.is0():
                # tangent contact at P (X==P, affine, nonzero y): double zero
                # rescue (3x0 - lam^2)/(2 y0) with X=(xX.r ...) must be X==P
                x0 = xX.r; y0 = yX.r
                resc = (3*x0 - lam*lam) * pow(2*y0, -1, pp) % pp
                num = num*num*F2(resc)
            else:
                num = num*num*lv
            if nxt is not None:
                den = den*den*(xX - F2(nxt[0]))
                T = nxt
            else:
                T = None
        else:
            if lv.is0():
                # chord contact: X is one of the zeros {T, P, -(T+P)}
                # contact slope from curve: (3xX^2 + a) / (2 yX)
                # rescue = y'(X) - lam  (simple contact) computed in F2
                yprime = (F2(3)*(xX*xX) + F2(a)) * (F2(2)*yX).inv()
                resc = yprime - F2(lam)
                num = num*resc
            else:
                num = num*lv
            if nxt is not None:
                den = den*(xX - F2(nxt[0]))
                T = nxt
            else:
                T = None
    return num, den

def rescued_tate(E, N, P_int, Q_int, Ghelper, Ec2, rng, tries=300):
    """t(P, phi(Q)) via rescued f with offsets in phi(<G>) (outside supports).
    Cheap prevalidation of poles/contacts BEFORE launching the O(N) chain;
    good offsets cached and reused (pairing is offset-independent)."""
    pp = E.p
    FE = (pp*pp - 1)//N
    PHI_G = (F2(-Ghelper[0]), F2(0, Ghelper[1]))
    X0 = (F2(-Q_int[0]), F2(0, Q_int[1]))
    cache = getattr(rescued_tate, '_offset_cache', {})
    key = pp
    good = cache.get(key, [])
    def valid_point_pair(Xs, S):
        # pole/contact prescreen: affine, off verticals-through-P, not ±P
        if S is None or Xs is None: return False
        if S == (F2(P_int[0]), F2(P_int[1])) or S == (F2(P_int[0]), F2(-P_int[1])):
            return False
        if Xs == (F2(P_int[0]), F2(P_int[1])) or Xs == (F2(P_int[0]), F2(-P_int[1])):
            return False
        if S[0] == F2(P_int[0]) or Xs[0] == F2(P_int[0]): return False
        if S[1].is0() or Xs[1].is0(): return False
        return True
    for S in good:
        Xs = Ec2.add(X0, S)
        if not valid_point_pair(Xs, S): continue
        try:
            n1, d1 = rescued_f(E, N, P_int, Xs)
            n2, d2 = rescued_f(E, N, P_int, S)
            if n1.is0() or d1.is0() or n2.is0() or d2.is0(): continue
            val = f2pow((n1*d2)*(d1*n2).inv(), FE)
            if not val.is0(): return val
        except (ValueError, ZeroDivisionError):
            continue
    for _ in range(tries):
        j = rng.randrange(1, N)
        S = Ec2.mul(j, PHI_G)
        if not valid_point_pair(Ec2.add(X0, S), S): continue
        Xs = Ec2.add(X0, S)
        try:
            n1, d1 = rescued_f(E, N, P_int, Xs)
            n2, d2 = rescued_f(E, N, P_int, S)
            if n1.is0() or d1.is0() or n2.is0() or d2.is0(): continue
            val = f2pow((n1*d2)*(d1*n2).inv(), FE)
            if not val.is0():
                cache.setdefault(key, []).append(S)
                rescued_tate._offset_cache = cache
                return val
        except (ValueError, ZeroDivisionError):
            continue
    raise RuntimeError('rescued_tate degenerate')
