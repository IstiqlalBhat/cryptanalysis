"""HYBRID Pohlig-Hellman MOV breaker — definitive version.
Legs: 2-primary -> curve-side BSGS in E(F_p) (immune to final-exp 2-compression);
      odd primes -> pairing-side BSGS in mu_{pe} (my rescued engine, exact there).
Everything else unchanged; full verification against public key per secret.
"""
import math, random, time, sys
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1] / 'core'))
from lab_ec import EC, is_prime, factor_small, tonelli_sqrt, crt
from pair_lib import F2, E2, f2pow
from rescued import rescued_tate

def bsgs_generic_pow(gen, tgt, pe, one):
    """BSGS in cyclic <gen> of order pe (elements with *, represented as objects)."""
    m = math.isqrt(pe) + 1
    tbl = {}; cur = one
    for j in range(m):
        if (cur.r, cur.i) not in tbl:
            tbl[(cur.r, cur.i)] = j
        cur = cur*gen
    stp = gen**0 if hasattr(gen,'__pow__') else None
    # giant: gen^(pe - m mod pe)
    stp = one
    g2 = gen
    e = pe - (m % pe)
    while e:
        if e & 1: stp = stp*g2
        g2 = g2*g2; e >>= 1
    gam = tgt; got = None
    for i2 in range(m+2):
        key = (gam.r, gam.i)
        if key in tbl: return (i2*m + tbl[key]) % pe
        gam = gam*stp
    return None

def hybrid_mov_break(pbits_lo, pbits_hi, mtop, seed, trials=6):
    rng = random.Random(seed)
    while True:
        M = 2
        while M.bit_length() < mtop-1:
            q = rng.choice([3,5,7,11,13,17,19,23,29,31,37,41,43,47,53,59,61,67])
            if M.bit_length() + q.bit_length() <= mtop: M *= q
        pc = 2*M - 1
        if is_prime(pc) and 2**pbits_lo <= pc < 2**pbits_hi: break
    pp = pc; N = pp + 1
    fac, left = factor_small(N, limit=2**18)
    assert not left
    Ep = EC(pp,1,0); F2.P = pp; Ec2 = E2(F2(1),F2(0))
    G = None
    for x in range(2, pp):
        v = (x*x*x+x) % pp
        if v and pow(v,(pp-1)//2,pp)==1:
            T = (x, tonelli_sqrt(v,pp))
            if all(Ep.mul(N//q, T) is not None for q in fac):
                G = T; break
    assert G
    t0 = time.time()
    base = rescued_tate(Ep, N, G, G, G, Ec2, rng)
    t_pair = time.time()-t0

    one = F2(1)
    legs_odd = {q:e for q,e in fac.items() if q > 2}
    legs_two = {q:e for q,e in fac.items() if q == 2}

    wins = 0; tpair = 0.0; tsolve = 0.0
    for t in range(trials):
        k = rng.randrange(2, N)
        Q = Ep.mul(k, G)
        t0 = time.time()
        zeta = rescued_tate(Ep, N, G, Q, G, Ec2, rng)
        tpair += time.time()-t0
        t0 = time.time()
        ks, mods = [], []
        # 2-power legs on the CURVE side
        for q, e in legs_two.items():
            pe = q**e
            co = N//pe
            Pq = Ep.mul(co, G); Qq = Ep.mul(co, Q)
            m = math.isqrt(pe)+1
            tbl = {}; cur = None
            for j in range(m):
                key = cur
                if key not in tbl: tbl[key] = j
                cur = Ep.add(cur, Pq)
            ramp = Ep.mul((pe-(m%pe))%pe, Pq) if pe > 1 else None   # -m*Pq: giant steps must SUBTRACT
            gam = Qq; got = None
            for i2 in range(m+2):
                if gam in tbl:
                    got = (i2*m + tbl[gam]) % pe; break
                gam = Ep.add(gam, ramp)
            assert got is not None
            ks.append(got); mods.append(pe)
        # odd legs on the PAIRING side
        for q, e in legs_odd.items():
            pe = q**e
            e1 = f2pow(base, N//pe); z1 = f2pow(zeta, N//pe)
            got = bsgs_generic_pow(e1, z1, pe, F2(1))
            assert got is not None, f'pairing leg {pe} failed'
            ks.append(got); mods.append(pe)
        khat = crt(ks, mods)
        tsolve += time.time()-t0
        if Ep.mul(khat, G) == Q and khat % N == k % N:
            wins += 1
    return dict(p=pp, bits=pp.bit_length(), N=N, legs=len(fac),
                pair_setup=round(t_pair,2), avg_pairing=round(tpair/trials,2),
                avg_solve=round(tsolve/trials,3), wins=wins, trials=trials)

print('HYBRID MOV — final capability run')
print(f"{'p':>9} {'bits':>5} {'#legs':>6} {'pair-setup':>11} {'avg pairing':>12} {'avg solve':>10} {'score':>8}")
for (lo,hi,mt,sd,tr) in [(13,15,14,11,10),(15,17,16,12,6),(16,18,17,13,4),(17,19,18,14,3)]:
    r = hybrid_mov_break(lo,hi,mt,sd,trials=tr)
    print(f"{r['p']:>9} {r['bits']:>5} {r['legs']:>6} {r['pair_setup']:>11} "
          f"{r['avg_pairing']:>12} {r['avg_solve']:>10} {r['wins']:>4d}/{r['trials']:<3d}")
