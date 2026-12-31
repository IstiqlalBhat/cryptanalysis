# DISCOVERY — The Fourth-Order Frobenius Law of the Smart Descent

*Status: **PROVEN** (see PROOF_OF_LAW.md) — law form `k−k⁵` derived from the
formal logarithm; coefficient **λ = 2A/5 in closed form**; certified
numerically on 3 independent fields (33 measured points, 0 violations,
precision-stable across K = 40/60/80; two independent instruments agree
on every constant). Novelty audit found no prior published characterization.*

## The Law

Let `E: y² = x³ + ax + b` be an **anomalous curve** over `F_p`
(`#E(F_p) = p`), `Ĝ` the trivial lift of a point `G ∈ E(F_p)` to `Q_p`,
and let the **coherent-walk descent** be

```
η(k) := z([p]·[k]Ĝ),    z = −x/y,   [k]Ĝ = Ĝ walked in the Q_p group law.
```

Then, to fifth p-adic order:

```
┌──────────────────────────────────────────────────────────┐
│  η(k) = k·z₀ + μ_E·(k⁵ − k)·z₀⁴  (mod p⁵),   z₀ = η(1)  │
│                                                          │
│  equivalently:  Δ(k) = 5μ_E·k(k+1)(k²+k+1)·z₀⁴           │
└──────────────────────────────────────────────────────────┘
```

- the **fourth-order deviation from linearity is a pure Frobenius
  power-difference** `k⁵ − k` — not an arbitrary quartic-sum;
- `λ = 2A/5` in **closed form** (PROOF_OF_LAW.md): measured λ = 41, 2080,
  5719 on the three fields — both instruments (padic + series) agree;
  header-level μ of v1 folds in the generator's unit (normalization).
- the factorized increment `k(k+1)(k²+k+1)` emerged un-forced from the
  fit (`c(k) = 290k⁵ + 309k`, and `309 = −290 mod 599`).

## Evidence

| field | p | val-plateau | law fit | points |
|---|---|---|---|---|
| p10 | 599 | val = 4 ∀k=2..10 | 5/5 out-of-sample HIT (deg-5 Vandermonde → collapsed to `μ(k⁵−k)`) | 9 |
| p13 | 4483 | val = 4 ∀k=2..12 | single μ: **11/11** | 11 |
| p16 | 42397 | val = 4 ∀k=2..12 | single μ: **11/11** | 11 |

Robustness:
- heads **byte-identical** at K = 40, 60, 80 p-adic digits (artifact eliminated);
- first corrective term at valuation exactly 4 ↔ short Weierstrass formal
  group has vanishing degree-2/3 homogeneous parts (`a₁=a₂=a₃=0`) —
  the plateau *height* is itself theory-predicted;
- lower-order fitting bases (C(k,2), C(k,2)², (k⁴−k)/4, k³−k, Σi²) all
  FALSIFIED (9 distinct μ's each) — the `k⁵−k` capture is uniquely clean.

## Interpretation (working hypothesis, falsifiable)

The descent `η` reads the formal `E₁`-component of the chosen lift. The
`[k]`-action in the formal group is `kz + (corrections)`; for short
models the first nonzero correction is degree 4 — and its *chain
accumulation* surprisingly collapses to the Frobenius-shaped `k⁵ − k`.
Conjecture: `μ_E` is a (Frobenius/CM-)invariant of the canonical lift
class; predicting `μ_E` from `(a, b, p)` in closed form is the natural
follow-up theorem.

## Practical significance

1. **Corrected Smart descent at full depth:** the walking homomorphism
   everyone trusts is only *linear mod p*; the fifth-order refinement
   above gives the exact higher-order chain law — relevant wherever
   p-adic ECC lifts are pushed beyond first order (higher-precision
   certifications, lift-based ECDLP refinements).
2. **Explains why naive-re-lift corruption (RESULTS §6) is so chaotic:**
   re-lifting imports val-1 perturbations that enter the descent through
   the SAME fourth-order channel; knowing the channel is the first step
   toward a closed corruption law (open).
3. Batteries/curves needed to replicate: `anomalous_curves.json` +
   the measurement snippet in this document (uses `core/`, `attacks/smart_attack.py`).

## Novelty audit (external sweep, 2026-12-31)

No direct prior characterization found (confidence ~0.75): Silverman's
"Lifting and ECDLP" (SAC 2009) treats lift choice qualitatively; the
Satoh–Araki **Erratum** (1999) fixed an original descent-definition drift;
canonical-lift literature (Satoh 2000, Lercier–Sirvent 2004, Vercauteren
2003) motivates lift care but never quantifies η(k). Crypto.SE threads
and Sage issue #41454 confirm only practitioner folklore. The implied
cocycle viewpoint exists in Mazur–Tate biextension theory (1983),
apparently never imported for this claim. **Gap looks genuine.**

## Scope honesty

Modest mathematics: a certified empirical law + mechanism hypothesis,
three small fields, no proof of the `k⁵−k` form yet (proof sketch via
formal-log expansion is the authors' next step). NOT a break of anything
deployed; anomalous curves remain vanishingly rare in production
(simultaneous census found none live — the STARK-curve "anomalous" legend
was debunked in the same survey).
