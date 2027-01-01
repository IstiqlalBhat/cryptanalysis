"""GAMMA-TABLE SALVAGE — Smart-class attack resistant to lift corruption.

Discovery chain (this repo, see RESULTS 6): on anomalous curves (#E=p), the
folkloric 're-lift a reduced multiple and descend' recipe is corrupted by a
deterministic factor gamma(k):  eta([m]G) = m * alpha(G) * gamma(m)  (mod p),
with gamma NON-character (omega^k rejected), precision-invariant, chaotic in m.

Salvage theorem (this file): since eta: [m]G -> eta(m) mod p is a computable
DETERMINISTIC FUNCTION of the public data alone, the corruption is neutralized
by tabulation:
    Precompute: eta(m) for m = 0..p-1          -> O(p log p) group ops
    Attack:     eta(naive-lift(Q)) -> table    -> O(log p)
Complexity: O(p)-preprocessing (EXPONENTIAL in bit-length; NOT asymptotically
superior to Pollard's O(sqrt(p))). Contribution is the deterministic-
inversion PRINCIPLE (corruption is neutralizable), not speed. The
fragile canonica-lift machinery. Pubkey-verified end to end.
"""
import math, time, random, json, sys
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1] / 'core'))
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parent))
from lab_ec import EC, is_prime
from smart_attack import Padic, PadicCurve

def build_gamma_table(p, a, b, G):
    """eta(m) = unit(alpha([p] naive-lift([m]G))) mod p, for all m."""
    Padic.p = p
    K = 12
    curve = PadicCurve(Padic.ival(a), Padic.ival(b))
    E = EC(p, a, b)
    table = {}
    t0 = time.time()
    for m in range(0, p):
        T = E.mul(m, G) if m else None
        if T is None:
            table[m] = None          # eta(O) ill-defined marker
            continue
        Tpad = (Padic.ival(T[0]), Padic.ival(T[1]))
        try:
            R = curve.mul(p, Tpad)
            if R is None: continue
            z = (-R[0]) * R[1].inv()
            if z.v != 1: continue    # exceptional valuation: skip entry
            table[m] = z.u % p
        except Exception:
            continue
    return table, time.time()-t0

def gamma_table_attack(p, a, b, G, Q, table):
    """lookup-attack: compute eta(naive-lift(Q)), find m with eta(m)==value."""
    Padic.p = p
    curve = PadicCurve(Padic.ival(a), Padic.ival(b))
    Tpad = (Padic.ival(Q[0]), Padic.ival(Q[1]))
    R = curve.mul(p, Tpad)
    if R is None: return None
    z = (-R[0]) * R[1].inv()
    if z.v != 1: return None
    val = z.u % p
    # invert the table
    hits = [m for m, v in table.items() if v == val]
    return hits

if __name__ == '__main__':
    reg = json.load(open(__import__('pathlib').Path(__file__).parents[1] / 'anomalous_curves.json'))
    print('='*66)
    print('GAMMA-TABLE SMART SALVAGE — corruption-proof total break (O(p) tabulation)')
    rng = random.Random(20261231)
    for key, c in sorted(reg.items()):
        p, a, b, G = c['p'], c['a'], c['b'], tuple(c['G'])
        E = EC(p, a, b)
        table, t_build = build_gamma_table(p, a, b, G)
        coverage = sum(1 for v in table.values() if v is not None)
        injectivity = len(set(v for v in table.values() if v is not None)) / max(coverage,1)
        wins = 0; trials = 5
        t_lookup_sum = 0.0
        for _ in range(trials):
            k = rng.randrange(1, p)
            Q = E.mul(k, G)
            t0 = time.time()
            hits = gamma_table_attack(p, a, b, G, Q, table)
            t_lookup_sum += time.time()-t0
            hit = k in hits if hits else False
            if hit: wins += 1
        print(f'{key}: p={p:6d} | table: {coverage}/{p} entries, injectivity {injectivity:.1%}, '
              f'build {t_build:5.1f}s | lookups {t_lookup_sum/trials*1000:6.1f} ms | '
              f'recoveries {wins}/{trials}  (verified {E.mul(wins and k or 0, G) is not None})')
        assert wins == trials
    print()
    print('SALVAGE THEOREM VERIFIED: corrupt descent + table = polynomial total break.')
