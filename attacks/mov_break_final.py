"""MOV ATTACK — FINAL VERIFIED BREAK (rescued-pairing engine).
Supersingular curve y^2 = x^3 + x over F_p, p = 2M-1 smooth-constructed,
k=2 embedding -> transfer DLP to mu_{p+1} in F_{p^2}* and crush it.
Pipeline: own Miller+l'Hopital engine -> own pairing -> own mult PH -> own
verification against public key. Nothing imported beyond stdlib + my libs.
"""
import math, random, time, sys
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1] / 'core'))
from lab_ec import EC, is_prime, factor_small, tonelli_sqrt, crt
from pair_lib import F2, E2, f2pow
from rescued import rescued_tate

rng = random.Random(2027)
prog=print

# ---------------- 1. construct the field & curve ----------------
while True:
    M = 2
    while M.bit_length() < 12:
        q = rng.choice([3,5,7,11,13,17,19,23,29,31,37,41,43,47,53,59])
        if M.bit_length() + q.bit_length() <= 13: M *= q
    pc = 2*M - 1
    if is_prime(pc) and 2**11 <= pc < 2**13:
        break
pp = pc
NFULL = pp + 1                          # = 2M, smooth by construction
fp_fac, left = factor_small(NFULL, limit=2**18)
assert not left
print(f'field/curve constructed:')
print(f'  p = {pp}  ({pp.bit_length()} bits,  p = 3 mod 4)')
print(f'  #E = p+1 = {NFULL} = {fp_fac}   <- SMOOTH BY CONSTRUCTION')

Ep = EC(pp, 1, 0)
F2.P = pp
Ec2 = E2(F2(1), F2(0))

# ---------------- 2. generator (strict full order) ----------------
G = None
for x in range(2, pp):
    v = (x*x*x + x) % pp
    if not v or pow(v, (pp-1)//2, pp) != 1: continue
    T = (x, tonelli_sqrt(v, pp))
    if all(Ep.mul(NFULL//q, T) is not None for q in fp_fac):
        G = T; break
assert G and Ep.mul(NFULL, G) is None
print(f'  G = {G}   (strict full order verified)')

# ---------------- 3. the secret to steal ----------------
k_true = rng.randrange(2, NFULL)
Q_pub = Ep.mul(k_true, G)
print(f'  secret k  = {k_true}   ({k_true.bit_length()} bits)   [target]')

# ---------------- 4. pairing ----------------
t0 = time.time()
prog('  computing e(G,G)...')
base = rescued_tate(Ep, NFULL, G, G, G, Ec2, rng)
t_pair_base = time.time()-t0
assert f2pow(base, NFULL) == F2(1) and base != F2(1)
print(f'  e(G,G) = {base}   (mu_{NFULL}-member, nontrivial)   [{t_pair_base:.1f}s]')

# quick slot-2 battery (2 trials) — the property the attack relies on
for _ in range(2):
    kk = rng.randrange(2, NFULL)
    prog('  battery trial...')
    lhs = rescued_tate(Ep, NFULL, G, Ep.mul(kk, G), G, Ec2, rng)
    assert lhs == f2pow(base, kk), f'slot-2 battery failed at k={kk}'
print('  slot-2 bilinearity battery: PASS')

# ---------------- 5. THE TRANSFER (heart of MOV) ----------------
print()
print('MOV TRANSFER:  DLP in E(F_p)[p+1]  --->  DLP in mu_{p+1} < F_{p^2}*')
t0 = time.time()
prog('  computing e(G,Q)...')
zeta = rescued_tate(Ep, NFULL, G, Q_pub, G, Ec2, rng)
t_pair_zeta = time.time()-t0
print(f'  zeta = e(G, Q) = {zeta}')

def mult_ph(gen, tgt, order, fac):
    ks, mods = [], []
    for q, e in fac.items():
        pe = q**e
        e1 = f2pow(gen, order//pe); z1 = f2pow(tgt, order//pe)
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
        assert got is not None, f'leg {pe}'
        ks.append(got); mods.append(pe)
    return crt(ks, mods)

t0 = time.time()
k_rec = mult_ph(base, zeta, NFULL, fp_fac)
t_solve = time.time()-t0
print(f'  solved mu-side DLP: k_hat = {k_rec}   [{t_solve:.2f}s]')

# ---------------- 6. VERDICT ----------------
ok_pk = Ep.mul(k_rec, G) == Q_pub
ok_congruence = (k_rec % NFULL) == (k_true % NFULL)
print()
print('='*64)
print('BREAK CONFIRMED' if (ok_pk and ok_congruence) else 'CHECK FAILED')
print(f'  recovered k = {k_rec}')
print(f'  original  k = {k_true}')
print(f'  public-key verification : {ok_pk}')
print(f'  congruence verification : {ok_congruence}')
print(f'  timings: pairing {t_pair_base+t_pair_zeta:.1f}s | mu-DLP {t_solve:.3f}s')
print('='*64)
assert ok_pk and ok_congruence
