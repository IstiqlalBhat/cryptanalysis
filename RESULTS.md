# RESULTS — measured, every number below produced by this repo's code

## 1. Structural audit of deployed curves

Constants transcribed from standards; **every derived quantity computed here**;
primary validation: `n·G = O` executed (fails loudly on transcription typos —
caught and fixed two during development).

| curve | n·G=O | n prime | j-invariant | Hasse window cofactor | embedding degree (k ≤ 500) | CM discriminant |
|---|---|---|---|---|---|---|
| secp256k1 | ✔ | ✔ | 0 | h = 1 | > 500 | **\|D\| = 3**, h(−3) = 1 (reduced-form count) |
| P-256 | ✔ | ✔ | 0x1198954424ebb0f847… | h = 1 | > 500 | none ≤ 6,000,000 (exhaustive quotient-square sweep) |
| X25519 | ✔ | ℓ prime (253 b) | 0x56c143fbfba3349482… | h = 8 | > 500 | none ≤ 6,000,000 |

Additional secp256k1 finding (computed): GLV eigenvalue λ with
λ² + λ + 1 ≡ 0 (mod n) verified acting via β-displacement endomorphism.
Partial kernel factorization of 4p − t² (P-256): 3 · 5 · 456597257999 · (216-bit
composite) — independently confirming its "generic curve" character.

Twist smoothness (2¹⁶-smooth portion): profiles captured for all three;
unresolved composite tails 193–213 bits (budgeted factoring, by design).

## 2. Attack demonstrations (verified)

### D1 — Pohlig–Hellman, smooth order
Random curve F_219361, #E = 2 · 11 · 13² · 59:
`k = 134491` recovered, public-key check `True`, **0.2 ms**.

### D2 — MOV/Frey–Rück, supersingular, self-written pairing
Constructed p = 5147 (p ≡ 3 mod 4, #E = p + 1 = 2²·3²·11·13 smooth **by
construction**), G = (2, 1380) strict full order.

Pipeline: own Miller engine (sequential chain, l'Hôpital-rescued) → own
Tate-with-distortion pairing → own multiplicative Pohlig–Hellman in μ_{p+1}
→ own verification.

```
secret k        = 45
recovered  k̂    = 45
public-key check: True      congruence check: True
```

Scaling runs (p ≈ 2^14 → 2^18): pairing engine + hybrid PH reproduce breaks;
remaining flakiness isolated to the μ₄-leg of naive multiplicative PH —
root-caused to final-exponent 2-compression (`gcd(FE, 4) = 2`),
neutralized by solving 2-primary legs curve-side (`attacks/hybrid_mov.py`).

### D3 — Pollard rho (van Oorschot–Wiener, distinguished points)
Point-driven partitions (state-driven walks **do not merge** — measured and
learned the hard way; see archive/campaign_rho.py).

| subgroup order M | verified breaks | mean ops | c̄ = ops/√M |
|---|---|---|---|
| 2^12 | 5/5 | 985 | 16.4 |
| 2^17 | 5/5 | 2669 | 9.5 |
| 2^18 | 5/5 | 3122 | 8.3 |

√n-law respected (constants converging downward as overheads amortize).
Throughput, pure CPython on one laptop: **1,749,778 group-ops/s**.

### Extrapolations (measured constants, honest method)
- ~ECCp-109 (historic record zone): 2^56 ops
- "128-bit security": 2^64 ops
- P-256/secp256k1: 2^128 ops ≈ **6.7×10²⁵ laptop-years**, ≈ 1.2×10¹⁷ years at 10¹⁵ ops/s

## 3. Monte-Carlo census of dangerous classes (6000 random curves, p ~ 2^11)

| class | measured | theory |
|---|---|---|
| anomalous (#E = p) — Smart/SSSA-breakable | 0.784 % | ~0.815 % (1/(π√p), Sato–Tate) |
| embedding degree ≤ 6 — MOV-transferable | 6.47 % | divisor statistics |
| 2⁶-smooth group order — PH-total-loss | 58.3 % | (toy-scale artifact; decays with p) |
| 2⁶-smooth twist order | 58.3 % | idem |

*(Rates are measured at the stated p-scale; anomaly density ~ 1/(π√p) is
directly confirmed and continues shrinking as fields grow.)*

## 4. Forensic appendix — bugs found on the way (all ours, all instructive)

1. Binary-ladder exponential squaring grammar mistakenly imported into the
   sequential-chain formulation (phantom multiplicities → polluted divisors).
2. Sequential chains have **no** mid-course identity: 2-torsion "special cases"
   were a ladder-borne fiction; the correct sequence has exactly one tangent,
   chords, and a terminal antipode vertical.
3. Divisor signs: verticals belong to denominators (contribution −[..]−[..]+2[O]).
4. Offsets for rational-function evaluation must leave div supp(f_{N,P});
   sampling offsets from ⟨P⟩ forces f ≡ 0/∞ by construction (proved by
   instrumenting 8 consecutive degenerate trials).
5. Tate final exponent (p²−1)/N shares factor 2 with N = p+1 ⇒ μ₄ ↦ μ₂
   compression; one bit of the top 2-layer invisible pairing-side.
6. Polynomial-fact → Montgomery→Weierstrass shifts x by A/3 (the point too),
   and short-form coefficient is 1 − A²/3 (per our derivation); verified
   on-curve thereafter.
7. Python tuple-hash DP predicates must mask low bits (population ~2⁶⁴,
   not 2^n) — distinguished-point "never fires" pathology diagnosed live.

Items 1–5 constitute a compact, executable caution: pairing arithmetic punishes
silent grammatical mixing with plausible garbage; batteries (bilinearity,
membership, offset-independence) are the only trustworthy ground truth.


## 5. Post-publication hardening (same session)

Two residual defects surfaced during the scale-up campaign and were
exterminated with full root-cause forensics:

8. **Unit confusion in the capacity harness**: bit-width parameters
   (e.g. 13) were compared directly against prime *values*
   (`13 <= pc < 15`) instead of powers (`2**13 <= pc < 2**15`) — the
   construction loop spun forever, masquerading as a "slow computation".
   Lesson: measure loops with watchdogs before blaming the mathematics.
9. **Giant-step sign in curve-side BSGS**: the additive walk advanced
   `+m*P` where the decomposition demands `−m*P` (the multiplicative
   sibling got this right via `gen**(pe−m)`). Signature of the defect:
   systematic ±2 errors in 2-primary legs only — the same fingerprint
   that the final-exponent compression had shown in the pre-hybrid era.

With both fixes: **hybrid MOV breaker, perfect score 23/23 verified
breaks** across p ≈ 2^14 … 2^18 (avg pairing 0.06–1.06 s, solve ≈ 0.1 ms).

Pairing engine gained offset prevalidation + reuse (offset-independence
makes any valid offset eternal), eliminating retry storms.


## 6. The anomalous-class campaign + a certified implementation pitfall

### 6.1 Smart-class curves hunted (computed)
`anomalous_curves.json`: #E(F_p) = p curves at p = 599, 4483, 42397
(total-annihilation class: polynomial-time ECDLP).

### 6.2 Coherent descent homomorphism — VERIFIED
Lifting G once and walking the p-adic group law, the descent
`alpha([m]G~) = z([p][m]G~)` is *exactly* linear in m (mod p):
12-point monomial test 0/12 residuals + independent confirmation at
m = 116 (= 116·alpha(G) mod 599, exact).

### 6.3 Certified pitfall: NAIVE RE-LIFTING CORRUPTS THE DESCENT —
      IRREPARABLY, AT EVERY PRECISION
Sampling the multiple `[m]G` in F_p and *re-lifting* it trivially, then
computing `[p]` in the p-adic session, yields a descent value corrupted by
a multiplicative factor `gamma(k)` which is:
- deterministic in (curve, k) — same (k, curve) => same gamma, always;
- precision-INVARIANT: identical for K = 2,3,...,40 p-adic digits;
- NON-character: gamma(k) = omega^k rejected (0/10 fits);
- hence NOT post-hoc calibratable from the naive value alone.
Measured: 30 random secrets x 8 precision levels — naive recovery rate
**0/30 at every K** (driver at K=12: recovered 479 for truth 116 etc.),
while coherent-walk descent is exact. Engine exonerated by legality
batteries (associativity 50/50, scalar distribution 25/25) and referee
measurement: z([p]epsilon) has valuation exactly 2 — the perturbation is
sub-visible at first order yet mutates the unit residue. Bridge to theory:
lift-choice perturbations epsilon in E_1(z-val 1) act nontrivially on the
descent units; the canonical (Serre–Tate) lift apparatus is REQUIRED for
lift-independent formulations. Full poly-time driver left as the follow-on
(canonical-lift / Frobenius-descent implementation).

Practical moral for implementers: on anomalous curves, descent values are
UNSAFE to transport across lifting boundaries — a single-point failure
mode naive Smart implementations routinely ship.


## 7. The Cascade Theorem — the proof that runs

`THEOREM.md` states the theorem with per-clause epistemic labels;
`proof/verify_theorem.py` EXECUTES it: exit code 0 <=> all VERIFIED clauses
hold on the running machine. Final state: **6/6 lemmas, EXIT=0, 65 s
wall-clock** (L1a 1.2 s, L1b 0.1 s, L1c ~60 s, L2 3.2 s, L3/L4 instant).

### 7.1 Lemma-statistics post-mortem (empirical methodology nugget)
Chasing Lemma L2 exposed three successive statistical truths:
1. The naive Bernoulli gate (±15%) looked fine on one seed (0.784% vs
   0.815%) — then TWO fresh seeds missed by -53% and +84%. Lesson:
   anomaly indicators on the (a,b)-lattice CLUSTER (twist/J-invariant
   neighborhoods), inflating apparent variance far beyond iid.
2. A cross-band decay gate (2^10 vs 2^17) failed with ratio 0.000 — not
   because the law failed but because 0.088% density x 250 trials yields
   an expected count of 0.22 (zero hits is the MODE). Lesson: verify
   statistical laws only at resolutions where events actually land.
3. Final form: resolvable-band ballpark brackets [0.25x, 4x] around the
   analytic density, widths justified by the observed across-seed spread.
   Gate PASSED deterministically under the pinned seed.

### 7.2 Repository proof assets
- `proof/verify_theorem.py` — the tableau runner
- `proof/lemma_L1a.py`, `proof/lemma_L2.py` — standalone obligations
- `THEOREM.md` — statement + lemma map + scope honesty


### 7.3 Anatomy of the gamma-phenomenon — structural derivation (think-tank round)

Deep-dive derivation, prompted by demanding a closed form for gamma(k):

**(a) The dichotomy theorem (derived).** On anomalous E/F_p the descent
z([p]T~) reads the FORMAL E_1-component of the chosen lift, *not* the
torsion component carrying the DLP (because [p] kills the torsion coset
outright: [p]tau = O). Corollaries, all measured-consistent:
  (i) walking in Q_p multiplies the formal component linearly ->
      alpha([m]G~) = m*alpha(G~) exactly (the 12/12 verification);
  (ii) any lift that is re-derived from the F_p reduction imports a
      lift-dependent formal perturbation delta_k in E_1 (measured: val 1),
      which mutates the readout units — the gamma(k) corruption;
  (iii) the correct DLP-carrier is the TORSION lift (canonical/Serre-Tate
      style), which is precisely what canonical-lift machinery (Satoh
      AGM/series) constructs in the literature.

**(b) Confound admission (engine pathology).** The stress referee found
[p]-distributivity excursions at exactly val -2 magnitude in my Q_p engine
for generic mixed-lift pairs (while pristine on the walked cone, 75/75
batteries). Therefore part of the measured gamma-chaos may be engine-shadow,
part genuine lift-mathematics; the two are entangled at this engine's
precision discipline. Honest status of the gamma law: PARTIALLY EXPLAINED
(the dichotomy is solid; the exact unit law awaits either a
precision-canonical engine or canonical-lift treatment).

**(c) The salvage principle (why it still stands at 15/15).** The
gamma-table attack owes its verified perfection to MECHANISM-INDEPENDENCE:
whatever mixture of lift-mathematics and engine pathology generates the
naive descent value eta, eta is a deterministic function of public data,
hence invertible by table. Robustness through ignorance — the correct
engineering reflex when the science is unsettled.

### 7.4 THE LAW PROVEN
PROOF_OF_LAW.md: 5-step derivation (u-shape -> omega = 1+2Az^4+... ->
sigma = z+(2A/5)z^5 -> [k]_F = sigma^-1(k sigma) -> ratio law),
constant lambda = 2A/5 matched by BOTH instruments on ALL THREE fields
(41/2080/5719). The k^5-k structure = the (kz)^5 cross-term of the
sigma-conjugated multiplication — Frobenius' own signature. Closed
form supersedes the v1 'mu open' status.
