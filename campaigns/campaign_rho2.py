"""CAMPAIGN D v2: rho scaling via quasi-prime subgroup orders.
Hunt: curves whose #E = c*M with M prime, M >= N/16, c <= 16.
DLP solved in <M>-subgroup; scaling of ops vs M measured directly.
"""
import math, random, sys, time, json, os
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1] / 'core'))
from lab_ec import EC, is_prime, factor_small, tonelli_sqrt

def count_points(E):
    p,a,b=E.p,E.a,E.b
    c=1
    for x in range(p):
        v=(x*x*x+a*x+b)%p
        if v==0:c+=1
        elif pow(v,(p-1)//2,p)==1:c+=2
    return c

CACHE='/var/folders/_j/dtyqy2692xg9qg_9mhhhj0wm0000gn/T/opencode/ecclab/curves2.json'
cache = json.load(open(CACHE)) if os.path.exists(CACHE) else {}

def hunt(tag, plo, phi, min_M_bits):
    if tag in cache: return cache[tag]
    rng = random.Random(sum(map(ord,tag))+7919)
    t0=time.time(); tried=0
    while time.time()-t0 < 420:
        p = rng.randrange(2**plo, 2**phi)|1
        if not is_prime(p): continue
        for _ in range(30):
            a,b = rng.randrange(p), rng.randrange(p)
            if (4*a**3+27*b*b)%p==0: continue
            E=EC(p,a,b); tried+=1
            N=count_points(E)
            # strip small primes; need prime core, small cofactor
            m=N; cpart=1
            for q in (2,3,5,7,11,13,17,19,23,29,31):
                while m%q==0:
                    m//=q
                    if m>0: pass
            cof=N//m
            if cof<=32 and is_prime(m) and m.bit_length()>=min_M_bits:
                M=m
                G=None
                for x in range(p):
                    v=(x*x*x+a*x+b)%p
                    r=pow(v,(p-1)//2,p) if v else 0
                    if r==1:
                        cand=(x,tonelli_sqrt(v,p))
                        if E.mul(M,cand) is None and E.mul(M//2 if M%2==0 and M>4 else 1,cand) is not None:
                            G=cand;break
                if G:
                    cache[tag]=dict(p=p,a=a,b=b,N=N,M=M,Gx=G[0],Gy=G[1])
                    json.dump(cache,open(CACHE,'w'))
                    print(f'hunt[{tag}] p~2^{p.bit_length()} N={N} M={M} '
                          f'({tried} curves, {time.time()-t0:.1f}s)',flush=True)
                    return cache[tag]
    raise RuntimeError('hunt timeout '+tag)

def rho_subgroup(E, M, Pe, H, dp_bits, max_walks=64, seed=1):
    """Classical vW rho: next step indexed by the POINT (merges on collision);
    (a,b) carried alongside for the algebra. Anchors on point-hash DPs."""
    rng=random.Random(seed); ops=0
    ws=[(rng.randrange(1,M), rng.randrange(1,M)) for _ in range(4)]
    pre=[]
    for ga,gb in ws:
        pre.append(E.add(E.mul(ga,Pe), E.mul(gb,H)))   # point increment = ga*P + gb*H
        ops+=ga.bit_count()+gb.bit_count()
    mask=(1<<dp_bits)-1
    store={}
    for walk in range(max_walks):
        a0,b0=rng.randrange(M),rng.randrange(M)
        a,b=a0,b0
        Pt=E.add(E.mul(a0,Pe),E.mul(b0,H))
        ops+=a0.bit_count()+b0.bit_count()
        steps=0
        while steps < 6*math.isqrt(M)+120:
            hp=hash(Pt)
            if (hp & mask)==0 and steps>2:
                prev=store.get(hp)
                if prev is None:
                    store[hp]=(a,b,walk)
                elif prev[2]!=walk:
                    a2,b2,_=prev
                    denom=(b2-b)%M
                    if denom:
                        try:
                            k=((a-a2)*pow(denom,-1,M))%M
                            if E.mul(k,Pe)==H: return k,ops
                        except ValueError:
                            pass
                    # mismatch/coboundary nuisance: keep walking
            idx=hp & 3
            a=(a+ws[idx][0])%M; b=(b+ws[idx][1])%M
            Pt=E.add(Pt, pre[idx])
            ops+=1; steps+=1
        # walk expired; try fresh start
    return None,ops

print('='*72)
print('CAMPAIGN D v2: measured rho scaling in prime-order subgroups')
cfg=[('d14',13,15,12),('d18',17,19,16),('d21',20,22,18)]
rows=[]
for tag,lo,hi,mb in cfg:
    C=hunt(tag,lo,hi,mb)
    p,a,b,N,M = C['p'],C['a'],C['b'],C['N'],C['M']
    E=EC(p,a,b); G=(C['Gx'],C['Gy'])
    rng=random.Random(11)
    k_true=rng.randrange(2,M)
    H=E.mul(k_true,G)
    dp_bits=max(3, M.bit_length()//2-3)
    t0=time.time()
    k,ops=rho_subgroup(E,M,G,H,dp_bits,max_walks=96,seed=int(tag[-2:],16) or 7)
    dt=time.time()-t0
    assert k is not None and E.mul(k,G)==H, f'rho fail {tag}'
    c=ops/math.isqrt(M)
    rows.append((M.bit_length(),ops,c,dt))
    print(f'M~2^{M.bit_length():3d}: VERIFIED break | ops={ops:>9d} c={c:8.2f} | {dt:6.2f}s')
print()
cs=[r[2] for r in rows]
mean=sum(cs)/len(cs)
spread=(max(cs)-min(cs))/mean
print(f'sqrt-law: c=[{", ".join(f"{c:.1f}" for c in cs)}] spread {spread:.1%}')
ops_sec=sum(r[1] for r in rows)/sum(r[3] for r in rows)
print(f'throughput (this pure-python impl): {ops_sec:,.0f} group-ops/s')
print()
print('EXTRAPOLATION (ops = c*sqrt(n), c=%.1f measured):' % mean)
for bits,label in ((112,'~ECCp-109 historic record zone'),
                   (128,'"128-bit security"'),
                   (256,'P-256 / secp256k1 full')):
    ops=mean*2**(bits/2)
    yr_here=ops/ops_sec/3.15e7
    yr_rig=ops/1e9/3.15e7
    yr_planet=ops/1e15/3.15e7
    print(f'  {label:34s}: 2^{bits/2:.0f} ops -> '
          f'here {yr_here:.3g}y | 1e9ops/s {yr_rig:.3g}y | 1e15ops/s planet {yr_planet:.3g}y')
print()
print('CAMPAIGN D v2 COMPLETE')
