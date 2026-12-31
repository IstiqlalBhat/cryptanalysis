"""AUDIT A3: CM disc search reordered (divisibility gate FIRST), wide window."""
import math, sys, time
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1] / 'core'))
from lab_ec import is_prime, factor_small

SEC  = dict(p=2**256-2**32-977,
            n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141)
P256 = dict(p=2**256-2^224+2**192+2^96-1 if False else 2**256-2**224+2**192+2**96-1,
            n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551)
X25  = dict(p=2**255-19,
            n=2**252+27742317777372353535851937790883648493)

def strictly_squarefree_pos(m):
    if m <= 1: return False
    f, left = factor_small(m, limit=2**15)
    if left: return None
    return all(e == 1 for e in f.values())

def count_reduced_forms(D):
    assert D < 0 and (D % 4) in (0, 1)
    h = 0
    for a in range(1, math.isqrt(-D//3)+2):
        bs = -a+1 + ((D - (-a+1)) % 2)
        for b in range(bs, a+1, 2):
            num = b*b - D
            if num % (4*a): continue
            c = num // (4*a)
            if c < a: continue
            if (abs(b) == a or a == c) and b < 0: continue
            h += 1
    return h

L = 200000
fund_cache = {}
t0 = time.time()
for nm, C, h_exp in (('secp256k1', SEC, 1), ('P-256', P256, 1), ('X25519', X25, 8)):
    p, n = C['p'], C['n']
    t = p + 1 - h_exp*n
    v = 4*p - t*t
    hits = []
    t1 = time.time()
    for aD in range(3, L+1):
        if v % aD: continue
        s2 = v // aD
        s = math.isqrt(s2)
        if s*s != s2 or s == 0: continue
        D = -aD
        # candidate: aD = |D|·(s/g)² reductions come later; record raw candidates
        hits.append((aD, s))
    # raw hits are |v's divisor| with square quotient; TRUE disc = squarefree part of aD combos:
    # canonical CM disc: aD = |D| * square? no: v = |D| s². So aD itself multiplied by any
    # square q² absorbed into s also passes. Extract MINIMAL: for each hit reduce aD by squares.
    finals = set()
    for aD, s in hits:
        if aD in fund_cache:
            finals.add((fund_cache[aD],)); continue
        # find squarefree kernel of aD where still holding s>=1
        m = aD
        for q in range(2, math.isqrt(m)+1):
            while m % (q*q) == 0: m //= q*q
        fund_cache[aD] = m
        finals.add((m,))
    uniq = sorted({x[0] for x in finals})
    print(f'{nm}: {len(hits)} raw square-quocient hits; kernels {uniq[:12]} '
          f'({time.time()-t1:.1f}s)')
    if uniq:
        Dm = uniq[0]
        Dneg = -Dm
        sf = strictly_squarefree_pos(Dm) if Dm % 4 in (1, 2) else \
             (strictly_squarefree_pos(Dm//4) if Dm % 4 == 0 else None)
        hc = count_reduced_forms(Dneg)
        print(f'   minimal |D| = {Dm}: fundamental? {sf}; class number h({Dneg}) = {hc}')
print(f'elapsed {time.time()-t0:.1f}s')
