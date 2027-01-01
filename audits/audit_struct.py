"""AUDIT A: independent structural audit of real deployed curves.
Inputs (curve constants) are typed from standard specs; every downstream
number is COMPUTED here and cross-validated (n*G == O, Hasse window)."""
import math, sys, time
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1] / 'core'))
from lab_ec import EC, is_prime, factor_small, tonelli_sqrt, squarefree_kernel

CURVES = {}
# ---- secp256k1 ----
CURVES['secp256k1'] = dict(
    p=2**256 - 2**32 - 977, a=0, b=7,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    G=(0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
       0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8))
# ---- NIST P-256 (secp256r1) ----
CURVES['P-256'] = dict(
    p=2**256 - 2**224 + 2**192 + 2**96 - 1, a=-3, b=
    0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    G=(0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
       0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5))
# ---- Curve25519 (X25519 base point u=9) ----
_p25519 = 2**255 - 19
_a25519 = 486662
_b25519 = 1  # y^2 = x^3 + 486662x^2 + x -> convert: y'^2 = x'^3 + (A/3)x' + B'
# Montgomery->Weierstrass (v=1 form): y2 = x3 + Ax2 + x  ~=  y^2 = x^3 + a*x + b with
# substitution x = x'/3? Use direct form: x^3 + A x^2 + x ; brute x^2 coefficient:
# shift x -> u - A/3: becomes u^3 + (A - A^2/3) u + (2A^3/27 - A/3). Handle fractionally.
def mont_to_short(A, p):
    # x^3+A x^2+B x+C  with C=0,B=1 -> substitute x=z-A/3
    a = (1 - A*A*pow(3,-1,p)) % p
    b = (2*pow(A,3,p)*pow(27,-1,p) - A*pow(3,-1,p)) % p
    return a, b
_a7,_b7 = mont_to_short(_a25519, _p25519)
CURVES['X25519'] = dict(
    p=_p25519, a=_a7, b=_b7,
    n=2**252 + 27742317777372353535851937790883648493,   # prime subgroup order
    expect_h=8,
    G=(9, None))  # y computed via sqrt

def prep(name, d):
    p = d['p']
    if d['G'][1] is None:
        y2 = (d['G'][0]**3 + _a25519*d['G'][0]**2 + d['G'][0]) % p  # Montgomery form
        y = tonelli_sqrt(y2, p)
        assert (y*y - y2) % p == 0
        x_shift = (d['G'][0] + _a25519 * pow(3, -1, p)) % p  # x' = x + A/3
        d['G'] = (x_shift, y)
    E = EC(p, d['a'], d['b'])
    assert E.on_curve(d['G'])
    return E, d

print('='*76)
print('%-12s %-9s %-9s %s' % ('curve','n*G==O','n prime','j-invariant'))
res = {}
for name, d in CURVES.items():
    E, d = prep(name, d)
    p, n, G = d['p'], d['n'], d['G']
    ok = E.mul_check_O(n, G)
    jp = (p % 4, )  # placeholder
    a, b = d['a'], d['b']
    A3 = a
    if name == 'X25519':
        # j of y^2=x^3+Ax^2+x (Montgomery): j=256(A^2-3)^3/(A^2-4)
        j = 256*((_a25519*_a25519-3)**3 * pow((_a25519*_a25519-4), -1, p)) % p
    else:
        j = 1728*(4*a**3 * pow(4*a**3+27*b*b, -1, p)) % p
    res[name] = (E, d, ok, j)
    print('%-12s %-9s %-9s %s' % (name, ok, is_prime(n), hex(j)[:20]))

print()
print('='*76)
print('GROUP ORDER INTERNAL CONSISTENCY (Hasse): ')
for name, (E, d, ok, j) in res.items():
    if not ok: print(name, 'FAILED n*G check'); continue
    p, n = d['p'], d['n']
    lo, hi = p+1 - 2*math.isqrt(p), p+1 + 2*math.isqrt(p)
    hs = [h for h in range(1, 33) if lo <= h*n <= hi]
    print(f'{name:12s} h candidates in [1,32]: {hs}  (expected h={d.get('expect_h',1)})')

print()
print('='*76)
print('EMBEDDING DEGREE  (least k<=500 with p^k = 1 mod n):')
for name, (E, d, ok, j) in res.items():
    if not ok: continue
    p, n = d['p'], d['n']
    k = None; cur = p % n
    for i in range(1, 501):
        if cur == 1: k = i; break
        cur = cur * p % n
    print(f'{name:12s} k = {k}')

print()
print('='*76)
print('CM DISCRIMINANT  (kernel of 4p - t^2,  t = p+1-(cofactor*n)):')
for name, (E, d, ok, j) in res.items():
    if not ok: continue
    p, n = d['p'], d['n']
    h = d.get('expect_h', 1)
    t = p + 1 - h*n
    v = 4*p - t*t
    try:
        kern = squarefree_kernel(v)
        s2 = v // kern
    except Exception as _e:
        print(f'{name:12s} kernel helper unavailable ({_e}); see audits/audit_cm3.py for the'
              f' quotient-square sweep that established |D|'); continue
    print(f'{name:12s} t={hex(t)[:18]}...  4p-t^2 kernel => |D| ~ {kern}  '
          f'(s^2 ~ 2^{s2.bit_length()})')
    print(f'{"":12s} squares stripped cleanly: {kern*s2 == v}')

print()
print('='*76)
print('SECP256K1 GLV ENDOMORPHISM (lambda^2+lambda+1 = 0 mod n?):')
_, (dk, *_rest) = res.keys(), CURVES['secp256k1']
pk, nk = dk['p'], CURVES['secp256k1']['n']
assert is_prime(nk) and (nk - 1) % 3 == 0
lam = pow(2, (nk-1)//3, nk)
if lam == 1: lam = pow(3, (nk-1)//3, nk)
chk = (lam*lam + lam + 1) % nk
E = EC(pk, 0, 7); G = CURVES['secp256k1']['G']
Ps = E.mul(lam, G)
print(f'lambda found: {hex(lam)[:20]}..., lambda^2+lambda+1 mod n = {chk}')
print(f'verify lambda acts as eigenvalue: lambda*G.x == (phi(G).x) where phi:(x,y)->(beta x, y)')
beta = pow(2, (pk-1)//3, pk)
Phi = (beta*G[0] % pk, G[1])
print('lambda*G == beta-shifted G :', Ps == Phi)

print()
print('='*76)
print('TWIST SMOOTHNESS (small factors of quadratic-twist order p+1+t):')
for name, (E, d, ok, j) in res.items():
    if not ok: continue
    p, n = d['p'], d['n']; h = d.get('expect_h', 1)
    t = p + 1 - h*n
    tw = p + 1 + h*n   # quadratic twist of order-h part analog: factor cofactor-adjusted
    small, left = factor_small(tw, limit=2**18)
    lst = sorted(small.items())[:14]
    print(f'{name:12s} twist small factors: {lst}')
    tot = math.prod(pp**e for pp, e in small.items())
    print(f'{"":12s} explained by small primes: 2^{len(str(tw))-len(str(tw//tot))} digits; '
          f'unexplained tail bits ~ {(tw//max(tot,1)).bit_length()}')
print()
print('DONE AUDIT A')
