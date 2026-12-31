"""Lemma L1a obligation: group-order fault class total break, pubkey-verified."""
import sys, random
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'core'))
from lab_ec import EC, is_prime, factor_small, tonelli_sqrt, pohlig_hellman

rng = random.Random(424242)
found = None
for trial in range(300):
    p = rng.randrange(2**17, 2**18) | 1
    if not is_prime(p): continue
    a, b = rng.randrange(p), rng.randrange(p)
    if (4*a**3 + 27*b*b) % p == 0: continue
    E = EC(p, a, b); N = E.order_bruteforce()
    f, left = factor_small(N, limit=2**16)
    if left: continue
    if max(f) <= 2**13 and len(f) >= 4:
        found = (p, a, b, E, N, f); break
p, a, b, E, N, fac = found
G = None
for x in range(p):
    v = (x*x*x + a*x + b) % p
    r = pow(v, (p-1)//2, p) if v else 0
    if r == 1:
        cand = (x, tonelli_sqrt(v, p))
        if all(E.mul(N//q, cand) is not None for q in fac):
            G = cand; break
assert G is not None
k = rng.randrange(2, N)
Q = E.mul(k, G)
kr = pohlig_hellman(E, Q, G, N, fac)
assert E.mul(kr, G) == Q, 'L1a pubkey check FAILED'
assert kr % N == k % N
print('L1a pubkey-verified: smooth-order ECDLP broken in poly-time')
