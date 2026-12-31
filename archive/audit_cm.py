"""AUDIT A2 (clean): CM discriminant via candidate sweep + reduced-form class count,
twist smoothness profile (bounded rho budget)."""
import math, sys, time
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1] / 'core'))
from lab_ec import is_prime, factor_small

SEC  = dict(p=2**256-2**32-977,
            n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141)
P256 = dict(p=2**256-2**224+2**192+2**96-1,
            n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551)
X25  = dict(p=2**255-19,
            n=2**252+27742317777372353535851937790883648493)

def fundamental_discs(L):
    def sqfree(m):
        if m <= 1: return False
        f, left = factor_small(m, limit=2**14)
        if len(left) > 0:
            return None  # unknown, skip (conservative)
        return all(e == 1 for e in f.values())
    out = []
    for D in range(-L, -2):
        m = -D
        if D % 4 == 1:
            sf = sqfree(m)
            if sf is True: out.append(D)
        elif D % 4 == 0:
            sf = sqfree(m // 4)
            if sf is True: out.append(D)
    return out

def count_reduced_forms(D):
    """h(D) = number of reduced positive definite binary quadratic forms."""
    assert D < 0 and D % 4 in (0, 1)
    h = 0
    a_bound = math.isqrt(-D // 3) + 1
    for a in range(1, a_bound + 1):
        # -a < b <= a, b ≡ D (mod 2)
        bstart = -a + 1
        if (D - bstart) % 2: bstart += 1
        for b in range(bstart, a + 1, 2):
            num = b*b - D
            if num % (4*a): continue
            c = num // (4*a)
            if c < a: continue
            if abs(b) == a or a == c:
                if b < 0: continue
            h += 1
    return h

t0 = time.time()
FUND = fundamental_discs(3000)
print(f'fundamental |D|<=3000 with provable squarefree check: {len(FUND)} ({time.time()-t0:.1f}s)')

for nm, C, h_expected in (('secp256k1', SEC, 1), ('P-256', P256, 1), ('X25519', X25, 8)):
    p, n = C['p'], C['n']
    t = p + 1 - h_expected*n
    v = 4*p - t*t
    hits = []
    for D in FUND:            # D stored negative
        if v % D == 0:
            s2 = v // D       # both signs align: v = D * (-s^2)
            if s2 < 0: continue
            s = math.isqrt(s2)
            if s*s == s2 and s > 0:
                hits.append((-D, s))
    print(f'\n{nm}:')
    print(f'  trace t bits = {t.bit_length()}, admissible CM discs: '
          f'{sorted(d for d, _ in hits)[:8]}')
    if hits:
        Dmin = min(hits)
        hcnt = count_reduced_forms(-Dmin[0])
        print(f'  minimal |D| = {Dmin[0]}, corresponding s is '
              f'{Dmin[1].bit_length()} bits; class number h({-Dmin[0]}) = {hcnt}')

# twist smoothness, bounded
print('\nTWIST ORDERS  (quadratic twist #E\' = p+1+h*n:), smoothness profile:')
for nm, C, h in (('secp256k1', SEC, 1), ('P-256', P256, 1), ('X25519', X25, 8)):
    p, n = C['p'], C['n']
    tw = p + 1 + h*n
    t0 = time.time()
    small, left = factor_small(tw, limit=2**16)
    tot = math.prod(q**e for q, e in small.items())
    tail = tw // tot
    print(f'  {nm:10s} small factors: {sorted(small.items(), reverse=True)[:10]}')
    print(f'             composite/unresolved tail: {tail.bit_length()} bits '
          f'({time.time()-t0:.1f}s)')

print(f'\nelapsed total {time.time()-t0:.1f}s')
