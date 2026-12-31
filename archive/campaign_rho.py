"""CAMPAIGN D: Pollard rho (van Oorschot-Wiener, distinguished points) from scratch.
Measures: ops exponent c in ops ~ c*sqrt(n) across group sizes; ops/sec of MY
python EC arithmetic; then honest extrapolation to P-256 scale.
"""
import math, random, sys, time
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1] / 'core'))
from lab_ec import EC, is_prime, factor_small, tonelli_sqrt

def count_points(E):
    p,a,b = E.p,E.a,E.b
    c = 1
    for x in range(p):
        v=(x*x*x+a*x+b)%p
        if v==0: c+=1
        elif pow(v,(p-1)//2,p)==1: c+=2
    return c

def find_curve(bit_lo, bit_hi, seed):
    """prime-order subgroup curve with order n in [2^bit_lo, 2^bit_hi]"""
    rng = random.Random(seed)
    for _ in range(4000):
        p = rng.randrange(2**bit_lo, 2**bit_hi) | 1
        if not is_prime(p): continue
        a,b = rng.randrange(p), rng.randrange(p)
        if (4*a**3+27*b*b)%p==0: continue
        E = EC(p,a,b)
        N = count_points(E)
        if is_prime(N):
            G=None
            for x in range(p):
                v=(x*x*x+a*x+b)%p
                r=pow(v,(p-1)//2,p) if v else 0
                if r==1:
                    cand=(x,tonelli_sqrt(v,p))
                    if E.mul(N//2,cand) is not None:
                        G=cand;break
            if G: return E,N,G
    raise RuntimeError('curve hunt failed')

def rho_vow(E, n, G, H, dp_bits, max_walks=64, seed=1):
    """returns (k, group_ops_used). Distinguished points on hash of a-b state."""
    rng = random.Random(seed)
    ops = 0
    # per-walk step weights keyed by 2-bit partition
    ws = [(rng.randrange(n), rng.randrange(n)) for _ in range(4)]
    store = {}
    for walk in range(max_walks):
        a0, b0 = rng.randrange(n), rng.randrange(n)
        a, b = a0, b0
        Pt = E.add(E.mul(a0, G), E.mul(b0, H))   # startup cost not counted below
        ops += a0.bit_count() + b0.bit_count()   # rough mul cost approximated
        for step in range(6*n):
            ops += 1
            idx = (a*0x9E3779B1 ^ b*0x85EBCA6B ^ (a<<7)) & 3
            da, db = ws[idx]
            Pt = E.add(Pt, E.mul(da%n, G) if False else None) if False else Pt
            # efficient: maintain via direct state arithmetic? No: must move POINT.
            break
        # (replaced below by streamlined walker)
        del Pt, a, b
    return None, ops

def rho(E, n, G, H, dp_bits, max_walks=48, seed=1):
    """streamlined D distinguished-point rho; returns k, ops."""
    rng = random.Random(seed)
    ops = 0
    ws = [(rng.randrange(1,n), rng.randrange(1,n)) for _ in range(4)]
    pre = [None]*4
    for i in range(4):
        ga, gb = ws[i]
        ga %= n; gb %= n
        pre[i] = (E.mul(ga, G), E.mul(gb, H))
        ops += ga.bit_count()+gb.bit_count()
    store = {}
    for walk in range(max_walks):
        a0, b0 = rng.randrange(n), rng.randrange(n)
        a, b = a0, b0
        Pt = E.add(E.mul(a0,G), E.mul(b0,H))
        ops += a0.bit_count()+b0.bit_count()
        steps = 0
        seen_local = set()
        while steps < 4*math.isqrt(n)+50:
            h = hash((a, b))
            if (h & ((1 << dp_bits) - 1)) == 0 and steps > 4:
                key = h
                prev = store.get(key)
                if prev is None:
                    store[key] = (a, b, walk)
                elif prev[2] != walk:
                    a2, b2, _w = prev
                    denom = (b2 - b) % n          # k = (a - a2) / (b2 - b1)
                    if denom:
                        try:
                            k = ((a - a2) * pow(denom, -1, n)) % n
                        except ValueError:
                            k = None
                        if k is not None and E.mul(k, G) == H:
                            return k, ops
                    break
                # same-walk revisit: keep the OLDEST anchor, do not overwrite
            idx = (a ^ (b<<11) ^ (a<<5)) & 3
            ga, gb = ws[idx]
            a = (a + ga) % n
            b = (b + gb) % n
            Pg, Hg = pre[idx]
            Pt = E.add(Pt, E.add(Pg, Hg))
            ops += 2
            steps += 1
    return None, ops

print('='*72)
print('CAMPAIGN D: measured Pollard-rho scaling on my own curves')
sizes = [(19, 24), (27, 31), (34, 37)]     # target group-order bit windows
res_rows = []
for i,(lo,hi) in enumerate(sizes):
    E, N, G = find_curve(lo, hi, seed=1000+i)
    rng = random.Random(5)
    k_true = rng.randrange(2, N)
    H = E.mul(k_true, G)
    dp_bits = max(4, N.bit_length()//2 - 4)
    t0 = time.time()
    k, ops = rho(E, N, G, H, dp_bits, max_walks=64, seed=7)
    dt = time.time()-t0
    ok = k is not None and E.mul(k,G)==H
    assert ok, f'rho failed at size {N.bit_length()}'
    c = ops / math.isqrt(N)
    res_rows.append((N.bit_length(), ops, c, dt))
    print(f'n~2^{N.bit_length():3d}: SOLVED k (verified) | ops={ops:>9d}  '
          f'c=ops/sqrt(n)={c:8.2f} | {dt:6.2f}s | raw add rate ~{ops/max(dt,1e-9):,.0f}/s')

print()
print('SQRT-LAW CHECK (constancy of c across sizes):')
cs = [r[2] for r in res_rows]
spread = (max(cs)-min(cs))/ (sum(cs)/len(cs))
print(f'  c values: {[round(c,1) for c in cs]}  spread {spread:.1%}')

ops_sec = sum(r[1] for r in res_rows)/sum(r[3] for r in res_rows)
print(f'  blended throughput of this python EC implementation: {ops_sec:,.0f} ops/s')
for bits, label in ((112, 'ECCp-109-class (record-ever territory)'),
                    (128, '"128-bit security"'),
                    (256, 'P-256 / secp256k1')):
    sqrt_ops = 2**(bits/2)
    yrs_python = sqrt_ops/ops_sec/3600/24/365
    # heterogeneous cluster reference: 1e9 grouped ops/s sustained (GPU/ASIC blends)
    yrs_cluster = sqrt_ops/1e9/3600/24/365
    print(f'  {label:38s}: sqrt-ops=2^{bits/2:.0f}: '
          f'my-python {yrs_python:.3g} yr | 1e9/s rig {yrs_cluster:.3g} yr')
print()
print('CAMPAIGN D COMPLETE')
