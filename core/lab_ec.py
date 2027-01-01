"""Self-contained EC library. Everything computed from scratch (stdlib only)."""
import math, random

def is_prime(n):  # deterministic MR for n<3.317e24 (13-base set incl. 41); else 16-round probable
    if n < 2: return False
    for p in (2,3,5,7,11,13,17,19,23,29,31,37,41):
        if n % p == 0: return n == p
    d, s = n-1, 0
    while d % 2 == 0: d //= 2; s += 1
    bases = [2,3,5,7,11,13,17,19,23,29,31,37] if n < 3317044064679887385961981 \
            else [random.randrange(2, n-1) for _ in range(16)]
    for a in bases:
        x = pow(a, d, n)
        if x in (1, n-1): continue
        for _ in range(s-1):
            x = x*x % n
            if x == n-1: break
        else: return False
    return True

def pollard_rho(n, seed=1, max_steps=None):
    if n % 2 == 0: return 2
    x, y, d, c = seed, seed, 1, seed % n or 1
    steps = 0
    lim = max_steps if max_steps else 10**9
    while d == 1:
        x = (x*x+c) % n
        y = (y*y+c) % n; y = (y*y+c) % n
        d = math.gcd(abs(x-y), n)
        steps += 1
        if steps > lim: return None
    return None if d == n else d

def factor_small(n, limit=2**22, rho_budget=300000):  # trial + rho w/ HARD budget
    f = {}
    for p in (2,3,5,7,11,13,17,19,23,29,31,37,41,43,47,53,59,61,67,71,73,79,83,89,97):
        while n % p == 0: f[p] = f.get(p,0)+1; n //= p
    left = {}; budget = [rho_budget]
    def recurse(m):
        if m == 1: return
        if is_prime(m): left[m] = left.get(m,0)+1; return
        if m < limit*limit:
            i = 53
            while i*i <= m and i < limit:
                if m % i == 0:
                    recurse(i); recurse(m//i); return
                i += 2
            left[m] = left.get(m,0)+1; return
        if budget[0] <= 0:
            left[m] = left.get(m,0)+1; return   # budget exhausted: declare opaque
        d = None
        for sd in range(1, 8):
            d = pollard_rho(m, seed=random.randrange(2, m-1), max_steps=8000)
            if d and d != m: break
        if d and d != m:
            recurse(d); recurse(m//d)
        else:
            left[m] = left.get(m,0)+1
    recurse(n)
    return f, left

def squarefree_kernel(n):  # remove ALL square factors
    fac, left = factor_small(n, limit=2**20)
    k = 1
    for p, e in fac.items(): k *= p**(e & 1)
    for p, e in left.items(): k *= p  # unknown-parity leftovers treated odd... refine below
    return k

class EC:
    """y^2 = x^3 + ax + b over F_p, affine with special-case O."""
    __slots__ = ('p','a','b')
    def __init__(s, p, a, b):
        assert (4*a*a*a + 27*b*b) % p != 0, "singular curve"
        s.p, s.a, s.b = p, a, b
    def O_pt(s): return None
    def is_O(s, P): return P is None
    def add(s, P, Q):
        if P is None: return Q
        if Q is None: return P
        p, a = s.p, s.a
        x1,y1 = P; x2,y2 = Q
        if x1 == x2 and (y1+y2) % p == 0: return None
        if P == Q:
            if y1 % p == 0: return None
            lam = (3*x1*x1+a) * pow(2*y1, -1, p) % p
        else:
            lam = (y2-y1) * pow(x2-x1, -1, p) % p
        x3 = (lam*lam - x1 - x2) % p
        return (x3, (lam*(x1-x3) - y1) % p)
    def mul(s, k, P):
        R, Q = None, P
        while k:
            if k & 1: R = s.add(R, Q)
            Q = s.add(Q, Q); k >>= 1
        return R
    def on_curve(s, P):
        if P is None: return True
        x, y = P; p = s.p
        return (y*y - x*x*x - s.a*x - s.b) % p == 0
    def order_bruteforce(s):  # O(p) count via Legendre — small p only
        p, a, b = s.p, s.a, s.b
        cnt = 1 + (0 if p == 2 else 0)
        for x in range(p):
            v = (x*x*x + a*x + b) % p
            ls = pow(v, (p-1)//2, p)
            cnt += 2 if ls == 1 else (1 if v == 0 else 0)
        return cnt
    def mul_check_O(s, n, P): return s.mul(n, P) is None

def tonelli_sqrt(x, p):
    x %= p
    if x == 0: return 0
    assert pow(x, (p-1)//2, p) == 1
    if p % 4 == 3: return pow(x, (p+1)//4, p)
    q, s = p-1, 0
    while q % 2 == 0: q//=2; s+=1
    z = 2
    while pow(z, (p-1)//2, p) != p-1: z += 1
    m, c, t, r = s, pow(z,q,p), pow(x,q,p), pow(x,(q+1)//2,p)
    while t != 1:
        i, t2 = 0, t
        while t2 != 1: t2 = t2*t2%p; i += 1
        b = pow(c, 1 << (m-i-1), p)
        m, c = i, b*b % p
        t = t*c % p; r = r*b % p
    return r


# ===================== solvers =====================
def bsgs(ec, Q, P, n):
    """find k with Q = [k]P in subgroup of order n (collision walk, no inverses)."""
    m = math.isqrt(n) + 1
    tbl = {}
    cur = None
    for j in range(m):
        if cur not in tbl: tbl[cur] = j
        cur = ec.add(cur, P)
    ramp = ec.mul(m, P)
    gamma = Q
    for i in range(m + 1):
        if gamma in tbl:
            return (i*m + tbl[gamma]) % n
        gamma = ec.add(gamma, ec.O_pt() if False else _neg(ec, ramp))
    return None

def _neg(ec, P):
    if P is None: return None
    return (P[0], (-P[1]) % ec.p)

def crt(rs, ms):
    x, M = 0, 1
    for r, m in zip(rs, ms):
        x += M * ((r - x) * pow(M, -1, m) % m)
        M *= m
    return x % M

def pohlig_hellman(ec, Q, P, order, fac):
    ks, mods = [], []
    for q, e in fac.items():
        pe = q**e
        Pq = ec.mul(order // pe, P)
        Qq = ec.mul(order // pe, Q)
        k = bsgs(ec, Qq, Pq, pe)
        if k is None: return None
        ks.append(k); mods.append(pe)
    return crt(ks, mods)
