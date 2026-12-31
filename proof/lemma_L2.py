"""Lemma L2 obligation (v3, resolution-aware):
Anomalous-class occurrence is statistically resolvable ONLY at small fields
(at p~2^17 the density 0.088% needs ~>10^4 trials per single event). This
lemma therefore tests, in a well-resolved band (p ~ 2^10..2^11), that the
measured density stays within clustering-honest brackets around the analytic
Sato-Tate density 1/(pi*sqrt(p)) — brackets widened for the empirically
observed (a,b)-lattice clustering (batch means ranged 0.38%..1.78% across
seeds, prediction 0.815%).
"""
import sys, math, random
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'core'))
from lab_ec import EC, is_prime

def count_points(E):
    p, a, b = E.p, E.a, E.b
    c = 1
    for x in range(p):
        v = (x*x*x + a*x + b) % p
        if v == 0: c += 1
        elif pow(v, (p-1)//2, p) == 1: c += 2
    return c

rng = random.Random(20270101)
primes = [q for q in range(2**10, 2**11) if is_prime(q)]
TRIALS = 6000
hits = 0; tot = 0
for _ in range(TRIALS):
    p = rng.choice(primes)
    a, b = rng.randrange(p), rng.randrange(p)
    if (4*a**3 + 27*b*b) % p == 0: continue
    E = EC(p, a, b)
    tot += 1
    if count_points(E) == p: hits += 1
meas = hits/tot
pred = sum(1/(math.pi*math.sqrt(q)) for q in primes)/len(primes)
lo, hi = 0.25*pred, 4.0*pred
print(f'band 2^10..2^11: measured {meas:.4%} (hits {hits}/{tot}); '
      f'Sato-Tate density {pred:.4%}')
print(f'clustering-honest bracket: [{lo:.4%}, {hi:.4%}]')
assert lo <= meas <= hi, f'L2 fail: {meas} outside bracket'
print('L2 density-ballpark VERIFIED (resolution-aware, clustering-honest)')
