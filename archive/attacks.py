"""ATTACK SUITE B v3 (final).
D1: Pohlig-Hellman break on smooth-order curve.
D2: MOV break on supersingular curve, pairing = self-implemented
    denominator-free Tate with distortion map (slot-2 verified).
Every recovered secret is verified against the public key.
"""
import math, random, time, sys
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1] / 'core'))
from lab_ec import (EC, is_prime, factor_small, tonelli_sqrt,
                    bsgs, pohlig_hellman, crt)
from pair_lib import F2, E2, f2pow, tate_dist

rng = random.Random(424242)

# ============================ D1 =====================================
print('='*72)
print('D1: POHLIG-HELLMAN TOTAL BREAK OF A SMOOTH-ORDER CURVE')
found = None
for trial in range(300):
    p = rng.randrange(2**17, 2**18) | 1
    if not is_prime(p): continue
    a, b = rng.randrange(p), rng.randrange(p)
    if (4*a**3 + 27*b*b) % p == 0: continue
    E = EC(p, a, b)
    N = E.order_bruteforce()
    f, left = factor_small(N, limit=2**16)
    if left: continue
    if max(f) <= 2**13 and len(f) >= 4:
        found = (p, a, b, E, N, f); break
p, a, b, E, N, fac1 = found
print(f'curve : y^2 = x^3 + {a}x + {b}  over F_{p}')
print(f'order : #E = {N} = {fac1}')
G = None
for x in range(p):
    v = (x*x*x + a*x + b) % p
    r = pow(v, (p-1)//2, p) if v else 0
    if r == 1:
        cand = (x, tonelli_sqrt(v, p))
        if all(E.mul(N//q, cand) is not None for q in fac1):
            G = cand; break
assert G is not None and E.mul(N, G) is None
k_true = rng.randrange(2, N)
Q_pub = E.mul(k_true, G)
t0 = time.time()
k_rec = pohlig_hellman(E, Q_pub, G, N, fac1)
dt = (time.time()-t0)*1000
ok = E.mul(k_rec, G) == Q_pub and k_rec % N == k_true % N
print(f'BREAK : k = {k_rec} (secret {k_true}) | pubkey check: {ok} | {dt:.1f} ms')
assert ok

# ============================ D2 =====================================
print()
print('='*72)
print('D2: MOV / FREY-RUECK BREAK — SUPERsingULAR, SELF-WRITTEN PAIRING')
while True:
    M = 2
    while M.bit_length() < 44:
        q = rng.choice([2,3,5,7,11,13,17,19,23,29,31,37,41,43,47,53,59,61,67])
        if M.bit_length() + q.bit_length() <= 45: M *= q
    pc = 2*M - 1
    if is_prime(pc) and pc.bit_length() >= 44: break
pp = pc; order_full = pp + 1
fp, left = factor_small(order_full, limit=2**18)
assert not left
print(f'p = {pp} ({pp.bit_length()} bits)   #E = p+1 = {fp}  [smooth by construction]')
Ep = EC(pp, 1, 0)
F2.P = pp
E2c = E2(F2(1), F2(0))

G = None
for _ in range(300):
    x = rng.randrange(2, pp)
    v = (x*x*x + x) % pp
    if not v or pow(v, (pp-1)//2, pp) != 1: continue
    T = (x, tonelli_sqrt(v, pp))
    if all(Ep.mul(order_full//q, T) is not None for q in fp):
        G = T; break
assert G and Ep.mul(order_full, G) is None
k_true = rng.randrange(2, order_full)
Q_pub = Ep.mul(k_true, G)
print(f'secret k: {k_true.bit_length()} bits | target Q = [{k_true}]G')

# pairing battery (second slot — the one MOV uses)
rp = random.Random(777)
eGG = tate_dist(E2c, order_full, G, G, rp)
assert f2pow(eGG, order_full) == F2(1) and eGG != F2(1), 'degenerate pairing'
bat_ok = True
for _ in range(5):
    k2 = rp.randrange(2, order_full)
    lhs = tate_dist(E2c, order_full, G, Ep.mul(k2, G), rp)
    rhs = f2pow(eGG, k2)
    if not (lhs == rhs or lhs == rhs.neg()):
        bat_ok = False; break
print('pairing battery (slot-2 bilinearity, 5 trials):', 'PASS' if bat_ok else 'FAIL')
assert bat_ok

eta  = eGG
t0 = time.time()
zeta = tate_dist(E2c, order_full, G, Q_pub, rp)
# multiplicative Pohlig-Hellman in mu_{p+1}
def mult_ph(gen, tgt, order, fac):
    ks, mods = [], []
    for q, e in fac.items():
        pe = q**e
        e1 = f2pow(gen, order//pe); z1 = f2pow(tgt, order//pe)
        m = math.isqrt(pe) + 1
        tbl = {}; cur = F2(1)
        for j in range(m):
            tbl[(cur.r, cur.i)] = j
            cur = cur*e1
        eim = f2pow(e1, pe - (m % pe))
        gam = z1; got = None
        for i in range(m+1):
            key = (gam.r, gam.i)
            if key in tbl: got = (i*m + tbl[key]) % pe; break
            gam = gam*eim
        assert got is not None, f'leg {pe}'
        ks.append(got); mods.append(pe)
    return crt(ks, mods)
k_rec = mult_ph(eta, zeta, order_full, fp)
dt = time.time()-t0
check = Ep.mul(k_rec, G) == Q_pub and k_rec % order_full == k_true % order_full
print(f'MOV BREAK: k = {k_rec} (secret {k_true}) | pubkey check: {check} | {dt:.2f} s')
assert check
print()
print('SUITE B COMPLETE.')
