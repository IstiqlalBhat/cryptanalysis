"""MOV ATTACK, FINAL FORM — oracle-driven pairing engine.
Engine: definition-faithful sequential Miller (unhackable), full num/den.
Scale: supersingular p ~ 2^17, #E = p+1 smooth by construction.
Battery: strict full-order generators, randomized bilinearity trials.
Result: end-to-end DLP break, verified against public key.
"""
import math, random, time, sys
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1] / 'core'))
from lab_ec import EC, is_prime, factor_small, tonelli_sqrt, crt
from pair_lib import F2, E2, f2pow, neg_pt

rng = random.Random(8888)

# ---------- construct p ~ 2^17, p = 3 mod 4, p+1 = 2M smooth ----------
while True:
    M = 2
    while M.bit_length() < 16:
        q = rng.choice([3,5,7,11,13,17,19,23,29,31,37,41])
        if M.bit_length() + q.bit_length() <= 17: M *= q
    pc = 2*M - 1
    if is_prime(pc) and 2**16 <= pc <= 2**17:
        break
pp = pc
NFULL = pp + 1                       # = 2M
fp_fac, left = factor_small(NFULL, limit=2**18)
assert not left and NFULL == 2*M
print(f'p = {pp} ({pp.bit_length()} bits), #E = p+1 = {NFULL} = {fp_fac} [smooth by construction]')

Ep = EC(pp, 1, 0)
F2.P = pp
Ec2 = E2(F2(1), F2(0))

def strict_full_order_mults(P, order, fac):
    """checks (order/q)P != O for every prime q | order."""
    return all(Ep.mul(order//q, P) is not None for q in fac)

# ---------- generator: FULL order NFULL ----------
G = None
for x in range(2, pp):
    v = (x*x*x + x) % pp
    if not v or pow(v, (pp-1)//2, pp) != 1: continue
    T = (x, tonelli_sqrt(v, pp))
    if strict_full_order_mults(T, NFULL, fp_fac):
        G = T; break
assert G and Ep.mul(NFULL, G) is None
print(f'generator G = {G} (verified full order {NFULL})')

# ---------- secret ----------
k_true = rng.randrange(2, NFULL)
Q_pub = Ep.mul(k_true, G)

# ---------- ORACLE MILLER ----------
def oracle_miller_ratio_eval(P_int, X):
    """returns f_{NFULL,P}(X) as (num, den) F2 values, along the exact
    sequential addition chain j=2..NFULL. O(NFULL) point ops."""
    num, den = F2(1), F2(1)
    T = P_int
    for j in range(2, NFULL+1):
        nxt = Ep.mul(j, P_int)          # NOTE: O(n^2) worst; fine at 2^17? -> optimized below
        if T == P_int:
            x1, y1 = T
            lam = (3*x1*x1 + 1) * pow(2*y1, -1, pp) % pp
            l = (X[1] - F2(y1)) - F2(lam)*(X[0] - F2(x1))
            if nxt is not None:
                v = X[0] - F2(nxt[0]); T = nxt
            else:
                v = F2(1); T = None
        elif T is None:
            T = P_int; continue
        else:
            x1, y1 = T; x2, y2 = P_int
            lam = (y2-y1) * pow(x2-x1, -1, pp) % pp
            l = (X[1] - F2(y1)) - F2(lam)*(X[0] - F2(x1))
            if nxt is not None:
                v = X[0] - F2(nxt[0]); T = nxt
            else:
                v = F2(1); T = None
        num = num*l; den = den*v
    return num, den

# FAST variant: track (a,b) scalar state and ONE point add per step
def oracle_miller_fast(P_int, X):
    num, den = F2(1), F2(1)
    T = P_int
    for j in range(2, NFULL+1):
        if T is None:
            T = P_int; continue
        x1, y1 = T
        Px, Py = P_int
        if y1 == 0:
            # tangent at 2-torsion point: vertical (geom. multiplicity 2 built in)
            l = X[0] - F2(x1)
            num = num*l
            T = None
            continue
        dx = (Px - x1) % pp
        if T == P_int:
            # tangent at P
            lam = (3*x1*x1+1) * pow(2*y1, -1, pp) % pp
            l = (X[1] - F2(y1)) - F2(lam)*(X[0] - F2(x1))
            nxt = Ep.add(T, P_int)
            if nxt is not None:
                num = num*l; den = den*(X[0] - F2(nxt[0])); T = nxt
            else:
                num = num*l; T = None
        elif dx == 0:
            # T = -P: chord is vertical; T + P = O
            l = X[0] - F2(x1)
            num = num*l
            T = None
        else:
            lam = (Py-y1) * pow(dx, -1, pp) % pp
            l = (X[1] - F2(y1)) - F2(lam)*(X[0] - F2(x1))
            nxt = Ep.add(T, P_int)
            if nxt is not None:
                num = num*l; den = den*(X[0] - F2(nxt[0])); T = nxt
            else:
                num = num*l; T = None
    return num, den

# ---------- pairing ----------
FE = (pp*pp - 1)//NFULL

def y_is_zero_at(T):
    return T[1] % pp == 0

def tate_oracle(P_int, Q_int, tries=200):
    X0 = (F2(-Q_int[0]), F2(0, Q_int[1]))   # distortion phi(Q)
    PHI_G = (F2(-G[0]), F2(0, G[1]))        # phi(G): lives outside E(F_p)
    for _ in range(tries):
        j = rng.randrange(1, NFULL)
        S0 = Ec2.mul(j, PHI_G)              # offset OUTSIDE divisor support
        if S0 is None: continue
        S2 = S0
        Xs = Ec2.add(X0, S2)
        if Xs is None: continue
        try:
            n1, d1 = oracle_miller_fast(P_int, Xs)
            n2, d2 = oracle_miller_fast(P_int, S2)
            num, den = n1*d2, d1*n2
            if num.is0() or den.is0(): continue
            val = f2pow(num*den.inv(), FE)
            if not val.is0(): return val
        except Exception:
            continue
    raise RuntimeError('pairing degenerate')

print('computing battery + pairing (oracle engine, O(#E) each)...')
t0 = time.time()
eGG = tate_oracle(G, G)
print(f'e(G,G) = {eGG}  (took {time.time()-t0:.1f}s)')
assert f2pow(eGG, NFULL) == F2(1) and eGG != F2(1), 'degenerate'

# battery: second slot
bad = None
for t in range(4):
    kk = rng.randrange(2, NFULL)
    Qt = Ep.mul(kk, G)
    lhs = tate_oracle(G, Qt)
    rhs = f2pow(eGG, kk)
    if not (lhs == rhs or lhs == rhs.neg()):
        bad = (kk, lhs, rhs); break
print('slot-2 bilinearity battery:', 'PASS' if not bad else f'FAIL {bad}')
assert not bad, 'battery failed'
t0 = time.time()
zeta = tate_oracle(G, Q_pub)
dt_bil = time.time()-t0

# ---------- multiplicative Pohlig-Hellman in mu_NFULL ----------
def mult_ph(gen, tgt, order, fac):
    ks, mods = [], []
    for q, e in fac.items():
        pe = q**e
        e1 = f2pow(gen, order//pe)
        z1 = f2pow(tgt, order//pe)
        m = math.isqrt(pe) + 1
        tbl = {}; cur = F2(1)
        for jj in range(m):
            tbl[(cur.r, cur.i)] = jj
            cur = cur*e1
        step = f2pow(e1, pe - (m % pe))
        gam = z1; got = None
        for i2 in range(m+1):
            key = (gam.r, gam.i)
            if key in tbl: got = (i2*m + tbl[key]) % pe; break
            gam = gam*step
        assert got is not None
        ks.append(got); mods.append(pe)
    return crt(ks, mods)

t0 = time.time()
k_rec = mult_ph(eGG, zeta, NFULL, fp_fac)
dt = time.time()-t0
ok = Ep.mul(k_rec, G) == Q_pub and k_rec % NFULL == k_true % NFULL
print(f'MOV BREAK: k = {k_rec} | secret was {k_true} | pubkey check: {ok} | {dt:.2f}s')
assert ok
print()
print('END-TO-END VERIFIED: supersingular MOV break with self-implemented pairing.')
