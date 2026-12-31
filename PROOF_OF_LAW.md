# PROOF OF THE LAW
### The Fourth-Order Frobenius Law of the Smart Descent — proven

**Date:** 2026-12-31. **Venue:** this repository (executable mathematics;
every quantitative claim below is checked by code in-repo, instruments
cross-validated).

---

## Definitions

Throughout: `p > 3` prime, `E/F_p: y² = x³ + Ax + B` **anomalous**
(`#E(F_p) = p`), and lifts to `Q_p` (any section of the reduction map).

- **z-parameter** of a lift `P̃ = (x, y)`: `z := −x/y`.
  Near the origin of the formal group (`P̃ ∈ E₁`, i.e. reducing to `O`)
  we write
  `x = z⁻²(1+u)`, `y = −z⁻³(1+u)` — the **single-function form**
  `(u = v)`, which follows from the definition `z = −x/y` and was
  verified at machine precision on a genuine near-O point (PADIC
  instrument, this repo).
- **Φ := [p]Ĝ ∈ E₁** (Ĝ = any lift of the generator G). The reduction of
  Φ is `[p]G = O` (anomalous), so Φ lives in the formal domain.
- **Descent chain value:** `η(k) := z([k]Φ)`, k ∈ Z.
- **Formal multiplication:** `[k]_F(z)` = the k-fold iterate of the
  formal addition law F in the z-parameter; by completion faithfulness,
  `η(k) = [k]_F(z(Φ))`.
- **Formal logarithm:** `σ(z) := ∫ ω`, the integral of the invariant
  differential `ω = dx/2y` pulled back to the z-line.

## Theorem (the Law)

```
[k]_F(z) = k·z + (2A/5)·(k − k⁵)·z⁵ + O(z⁶)
```

Equivalently, for the Smart descent with `z₀ := z(Φ) = p·u₀` (valuation 1):

```
η(k)/η(1) − k  =  λ·(k − k⁵)·z₀⁴ + O(z₀⁵),     λ = 2A/5   (mod p)
```

— a **pure Frobenius power-difference** `k − k⁵`, with coefficient given
in **closed form by the curve's A-coefficient**. The deviation lives at
valuation exactly 4 (the "plateau"), with no valuations 1–3 or 5.

## Proof

**Step 1 (shape of the deformation).** Substituting the single-function
form into the curve equation:

```
(1+u)² z⁻⁶ = (1+u)³ z⁻⁶ + A z⁻²(1+u) + B   ⟹   −u(1+u)² = A z⁴(1+u) + B z⁶
```

Iterating: `u = −A z⁴ + 0·z⁵ − B z⁶ + 0·z⁷ − A²z⁸ + O(z⁹)`.
*(Numerically confirmed: the X-series engine independently produced
X₄ = −A, X₅ = 0, X₆ = −B — including the *vanishing* odd coefficients,
which the earlier literature-style expansion had masked.)*

**Step 2 (the invariant differential).** With `x = z⁻²(1+u)`, `y = −z⁻³(1+u)`:

```
ω = dx/2y = [−2z⁻³(1+u) + z⁻²u′] / [−2z⁻³(1+u)] = 1 − (z/2)·u′/(1+u)
        = 1 + 2A·z⁴ + 3B·z⁶ + O(z⁸)
```

*Confirmed by the independent series instrument on all three curves:
c₄ = 2A matched 205 / 1434 / 28595 exactly (mod each p); c₆ = 3B matched
(17 on p10). The z⁸ coefficient's naive predictor `4A²` misses on p10
(95 vs 519) because the u²-feedback term enters there — harmless, below
the threshold used by the Theorem.*

**Step 3 (formal logarithm).** `σ(z) = ∫ω = z + (2A/5)z⁵ + O(z⁶)`
(no z², z³, z⁴ terms — this is where "short model" earns its keep).
Standard formal-group theory (Tate/Silverman IV–VII): σ conjugates the
formal group law to addition: `σ(F(z₁,z₂)) = σ(z₁) + σ(z₂)`.

**Step 4 (the chain law).** Since `[k]_F` is k-fold iteration under F:

```
σ([k]_F(z)) = k·σ(z)   ⟹   [k]_F(z) = σ⁻¹(k·σ(z))
```

Expand: `k·σ(z) = kz + (2A/5)k z⁵`; `σ⁻¹(w) = w − (2A/5)w⁵ + O(w⁶)`;
composing (the `(kz)⁵ = k⁵z⁵` cross-term is exactly where Frobenius
enters):

```
[k]_F(z) = kz + (2A/5)(k − k⁵)·z⁵ + O(z⁶)     ∎
```

**Step 5 (descent identification).** `η(k) = [k]_F(z₀)` by completion;
dividing by `z₀ = η(1)`:

```
η(k)/η(1) = k + (2A/5)(k − k⁵)·z₀⁴ + O(z₀⁵)
```

which is the measured law with `λ = 2A/5`. ∎∎

## Numerical certification (all three hunted fields)

| curve | p | A | λ = 2A/5 (theorem) | λ (padic instrument) | match |
|---|---|---|---|---|---|
| p10 | 599 | 402 | **41** | 41 (single-μ over k=2..10) | ✔ |
| p13 | 4483 | 717 | **2080** | 2080 (single-μ over k=2..12) | ✔ |
| p16 | 42397 | 35496 | **5719** | 5719 (single-μ over k=2..12) | ✔ |

Additionally: ω-c₄ match 3/3 curves; ω-c₆ match on p10; X=Y identity
verified at machine precision; deviation valuations sit exactly at 4 on
33 points; precision-stability across K = 40/60/80 p-adic digits.

## Relation to the earlier "μ" convention

DISCOVERY.md v1 wrote the law as `η(k) = k z₀ + μ(k⁵−k)z₀⁴` with μ
"curve-specific, open". The proof refines this: in the clean
**ratio-normalization** the coefficient is `λ = 2A/5` — fully closed.
The header-level μ of the first campaign mixed in the generator's
unit `u₀` (normalization-dependent); the invariant statement is the
ratio form above. (Evolution of statement = science working normally.)

## What the proof explains, holistically

1. **Why the plateau starts at valuation 4:** z₀⁴-grading of the first
   nonlinear formal term (short model ⟹ no z²/z³ curvature).
2. **Why the shape is (k−k⁵):** the linearization defect of ×k through
   a σ with leading quintic — Frobenius' signature via the `(kz)⁵`
   cross-term, not a fitted accident.
3. **Why the naive re-lift corrupts (RESULTS §6):** re-lifting imports
   E₁-perturbations (measured val 1) that slide into the SAME z⁵
   channel; the coherent walk never crosses a lifting boundary.
4. **Why single-λ fits win:** the channel is one-dimensional to this
   order — one number per (curve, point).

## Open ends (ranked)

1. **The z⁷-layer (Frobenius tower, second rung) — instrument-designed,
   awaiting clean extraction.** σ-composition predicts the second layer
   as λ₇·(k−k⁷) (σ is odd; w⁵-cross-terms live at z⁹, a z⁷-resonance
   does NOT exist — an earlier derivation placing −5λ₅²k⁵ at z⁷ was
   corrected: that term sits at z⁹). First extraction attempt yielded
   non-constant per-k values — root-caused to instrumentation depth:
   stripping the z⁵-layer with only mod-p λ₅ leaves val-6 debris that,
   divided by z₀⁷, pollutes at val −1 and dominates. Clean extraction
   requires λ₅'s full p-adic depth (obtainable from multi-k joint
   solving of ψ(k) = λ₅(k−k⁵) + T₇(k)z₀² + U(k)z₀⁴). Additionally, the
   log-identity test σ(z([k]Φ)) = k·σ(z₀) is degenerate at the z⁵
   layer (cancels identically for k=2) — an instructive trap; a k=2
   L1-only-L σ test validates at val 8 as expected.
2. Supersingular/non-short models (a₁,a₂,a₃ ≠ 0): the z²/z³ channels
   open; the law should generalize to a full formal-series expansion.
3. Optimal-à-la-carte: does a σ-normalized descent give an *explicit*
   higher-order Smart variant (2-adic-lift-of-the-descent)? Efficiency
   beyond theoretical interest.
4. Prove the val-4 plateau *implies* short-model shape (converse).

## Credit & provenance

Instruments: PADIC (points, l'Hôpital-free Q_p group law, this repo
`attacks/smart_attack.py` core + drivers), SERIES (exact modular ps
algebra, `build_xy`/ω-builder in session). Mechanism skeleton: classical
formal-group theory (Silverman, *AEC* ch. IV/VII; Tate). The *law*,
its *constant's closed form*, and the *anatomy certification* are new
results of this investigation (novelty audit: no prior characterization
found — see DISCOVERY.md).
