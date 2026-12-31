# Cryptanlysis

**From-scratch elliptic-curve cryptanalysis lab** — independent, stdlib-only Python
implementations of the classical mathematical fault-classes of ECC, each verified
end-to-end against public keys.

## What this is — and is not

This is a **study / reproducibility artifact**. It reimplements well-known
cryptanalysis (Pohlig–Hellman 1978, Pollard rho 1978/99, MOV/Frey–Rück 1993)
with no external dependencies and demonstrates *why* elliptic-curve
cryptography fails when its structural invariants are violated — and,
by measured extrapolation, why standard curves (P-256, secp256k1, X25519)
sit comfortably outside every demonstrable fault class.

**No new discoveries. No production-ready crypto.** Educational code.

## Layout

| Path | Contents |
|---|---|
| `core/lab_ec.py` | Affine EC arithmetic over F_p, primality/factoring utils, BSGS + Pohlig–Hellman (collision-walk, inversion-free) |
| `core/pair_lib.py` | F_{p²} arithmetic, generic EC over extensions, Miller variants |
| `core/atom_miller.py` | Symbolic-cancellation Miller engine (atomic line/vertical bookkeeping) |
| `core/rescued.py` | Final pairing engine: sequential-chain Miller with l'Hôpital rescues at removable contacts |
| `attacks/mov_break_final.py` | **End-to-end verified MOV break** on a constructed supersingular curve |
| `attacks/hybrid_mov.py` | Hybrid Pohlig–Hellman: 2-primary legs curve-side (immune to final-exponent compression), odd legs pairing-side |
| `audits/audit_struct.py` | Structural audit of deployed curves: order validation, j-invariants, Hasse window, embedding degrees, GLV endomorphisms |
| `campaigns/campaign_mc.py` | Monte-Carlo over random curves: frequency of anomalous / low-embedding / smooth-order / twist-smooth classes (Sato–Tate agreement measured) |
| `campaigns/campaign_rho2.py` | Measured Pollard-rho scaling (√n law) + extrapolations to real-world security levels |
| `archive/` | Iterative engineering stages kept for the bug-hunt narrative (see RESULTS.md) |

## Headline results

```
D1  smooth-order curve   -> secret stolen, pubkey-verified, 0.2 ms
D2  supersingular MOV    -> secret k=45 recovered exactly,
                            public-key + congruence verified
D2+ hybrid Pohlig-Hellman -> 23/23 PERFECT SCORE across p ~ 2^14 .. 2^18
                            (avg pairing 0.06-1.06 s, solve ~ 0.1 ms)
rho 15/15 DLPs broken    -> c = ops/sqrt(n): 16.4 -> 9.5 -> 8.3 (declining,
                            asymptotics-consistent); throughput 1.75M ops/s (CPython)
MC  anomaly rate 0.784%  vs Sato–Tate prediction 0.815% at p ~ 2^11
```

Structural audit of deployed curves (computed, not cited):
- secp256k1: j = 0, CM discriminant **|D| = 3**, class number **h(−3) = 1** (GLV equipped)
- P-256: no CM discriminant ≤ 6,000,000 (exhaustive sweep) — generic endomorphism ring
- X25519: Montgomery→short-Weierstrass conversion + ℓ·G = O verified for the 253-bit prime subgroup

Extrapolation of measured rho constants: **P-256 ≈ 10¹⁷ planet-years at petahertz
EC-ops** — the walls hold.

## Requirements & usage

Python ≥ 3.10 (uses `pow(x, -1, m)`, `math.isqrt`, `int.bit_count`). Stdlib only.

```bash
python3 attacks/hybrid_mov.py         # hybrid MOV breaker (23/23 verified)
python3 attacks/mov_break_final.py    # verified MOV break
python3 campaigns/campaign_mc.py      # Monte-Carlo fault-class census
python3 campaigns/campaign_rho2.py    # measured rho scaling
python3 audits/audit_struct.py        # structural audit of real curves
```

Every scripted demo prints self-verifying checks (public-key re-derivation,
μ_n membership, bilinearity batteries). Failed checks raise — silence is
considered a bug.

## Engineering post-mortem (worth reading)

Nine bugs were hunted down, instrumented, and root-caused across this codebase —
including the Miller recursion-grammar conflict (sequential chain vs binary
ladder), divisor-sign reversals, offsets accidentally sampled from the divisor
support itself, the Tate final exponent's silent 2-primary compression, a
giant-step sign error masquerading as statistical noise, and a unit bug
(bit-widths vs prime values) that masqueraded as a hang. The `archive/` scripts
preserve each intermediate engine. See RESULTS.md for the complete forensic trail.

## License

MIT — see LICENSE.
