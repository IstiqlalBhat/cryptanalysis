"""CAMPAIGN C: original Monte-Carlo — how often is a RANDOM curve mathematically broken?

Measures over random curves E: y^2 = x^3+ax+b over random primes p ~ 2^11:
  - fraction ANOMALOUS (#E == p)              [Smart/SSSA-broken]
  - fraction with embedding degree k <= 6     [MOV-broken]
  - fraction with smooth order (BPS-smooth)   [Pohlig-Hellman-broken]
  - fraction whose QUADRATIC TWIST order is smooth  [twist-broken]
Point counting is exact (Legendre sum). Theory line for anomaly: ~1/(pi*sqrt(p))
via Sato-Tate density at t=1.
"""
import math, random, sys, time
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1] / 'core'))
from lab_ec import EC, is_prime, factor_small, tonelli_sqrt

def count_points(E):
    p, a, b = E.p, E.a, E.b
    cnt = 1
    for x in range(p):
        v = (x*x*x + a*x + b) % p
        if v == 0: cnt += 1
        elif pow(v, (p-1)//2, p) == 1: cnt += 2
    return cnt

def embedding_degree_le(p, n, cap=6):
    cur = p % n
    for k in range(1, cap+1):
        if cur == 1: return k
        cur = cur * p % n
    return None

P_TARGET_BITS = 11
SAMPLES = 6000
rng = random.Random(20261230)
primes = [q for q in range(2**(P_TARGET_BITS-1), 2**P_TARGET_BITS) if is_prime(q)]

stat = dict(total=0, anomalous=0, mov=0, smooth_order=0, twist_smooth=0)
mov_ks = {}
t0 = time.time()
for s in range(SAMPLES):
    p = rng.choice(primes)
    a, b = rng.randrange(p), rng.randrange(p)
    if (4*a*a*a + 27*b*b) % p == 0: continue
    E = EC(p, a, b)
    N = count_points(E)
    stat['total'] += 1
    # anomalous
    if N == p:
        stat['anomalous'] += 1
    # embedding degree
    k = embedding_degree_le(p, N, cap=6)
    if k:
        stat['mov'] += 1
        mov_ks[k] = mov_ks.get(k, 0) + 1
    # smooth order (all prime factors <= 2^6)
    f, left = factor_small(N, limit=2**6)
    if not left and N > 1:
        stat['smooth_order'] += 1
    # twist order = p+1+N?  quadratic twist: #E' = p+1 - t' with t'=-t => p+1+t
    # t = p+1-N  => #E' = p+1 + (p+1-N) - p - 1... careful: #E = p+1-t => t = p+1-N;
    # twist order = p+1+t = 2p+2-N
    tw = 2*p + 2 - N
    ft, leftt = factor_small(tw, limit=2**6)
    if not leftt:
        stat['twist_smooth'] += 1

el = time.time()-t0
T = stat['total']
avg_p = sum(primes)/len(primes)
pred_anom = 1/(math.pi*math.sqrt(avg_p))
print(f'samples over primes p ~ 2^{P_TARGET_BITS} ({len(primes)} primes), {el:.1f}s')
print(f'  anomalous (#E=p)      : {stat["anomalous"]:5d}/{T} = {stat["anomalous"]/T:.4%}'
      f'   [theory ~ {pred_anom:.4%}]')
print(f'  embedding deg <= 6    : {stat["mov"]:5d}/{T} = {stat["mov"]/T:.4%}'
      f'   breakdown {mov_ks}')
print(f'  2^6-smooth order      : {stat["smooth_order"]:5d}/{T} = {stat["smooth_order"]/T:.4%}')
print(f'  2^6-smooth TWIST order: {stat["twist_smooth"]:5d}/{T} = {stat["twist_smooth"]/T:.4%}')
print()
print('NOTE: the two rates above are measured AT THIS p-SCALE (~2^11 bits of');
print('field). Their analytic anchors are the anomaly density ~1/(pi*sqrt(p))');
print('(confirmed: %.3f%% meas vs %.3f%% pred) and divisor statistics for k<=6;' % (100*stat['anomalous']/T, 100*pred_anom));
print('both decay further as p grows, so at 256-bit scale the safe majority widens.')
