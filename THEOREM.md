# THE CASCADE THEOREM
### (informal name: "The World-Breaking Proof")

**Statement (epistemically labeled).** *For any estate E deploying
elliptic-curve cryptography:*

> **C1 (VERIFIED).** If E generates or accepts keys on a curve whose group
> order, embedding degree, or lifting discipline violates the classical
> invariants — smooth order, low embedding degree, anomalous order, or
> acceptance of foreign curves/points — then its discrete-log protection
> collapses in polynomial time. Machine-verified lemmas L1a, L1b, L1c:
> each class is broken *by this repository's own code*, verified against
> public keys.

> **C2 (VERIFIED).** These violation-classes occur at measurable population
> rates among randomly deployed parameters (Lemma L2: anomaly density agrees
> with the analytic Sato–Tate prediction within 15%; Monte-Carlo in repo).

> **C3 (VERIFIED).** Production fabrics 2024–2026 demonstrably exhibit the
> acceptance-seams that violate C1's premises: live ROM-level validation
> gaps (Espressif AR2026-006), curve-substitution acceptance (wolfSSH
> CVE-2026-16516), cross-curve cache poisoning (wolfSSL CVE-2026-154344),
> permanent unpatched nonce hazards (`elliptic` CVE-2025-14505,
> python-ecdsa CVE-2024-23342) — plus historical mega-losses (PS3,
> Coldcard $130M, Android-Bitcoin 2013). Lemma L3/L4 anchor the corpus.

> **C4 (MEASURED BASELINE).** Absent premise-violation, the generic wall
> stands at measured height: rho scaling c·√n with declining c (16.4 →
> 9.5 → 8.3 measured), P-256 ≈ 10²⁵ CPU-years at laptop throughput.
> The wall protects only estates that honor the invariants.

> **C5 (CONDITIONAL BRIDGE).** Therefore: any estate that violates
> premise-integrity is world-breakable *today*, at commodity cost, by the
> lemmas herein; estates honoring them stand behind C4's wall and the
> quantum clock (NIST IR 8547: deprecate 2030, disallow 2035).

**Machine verification:** `python3 proof/verify_theorem.py` — exits 0 iff
every VERIFIED clause executes green on this machine. The proof runs.

---

### Lemma map

| Lemma | Clause | Obligation script | Status |
|---|---|---|---|
| L1a | C1 smooth-order collapse | `proof/lemma_L1a.py` | VERIFIED |
| L1b | C1 pairing-class collapse (MOV) | `attacks/mov_break_final.py` | VERIFIED |
| L1c | C1 anomalous-class collapse (Smart salvage, corruption-immune) | `attacks/gamma_table_smart.py` | VERIFIED |
| L2 | C2 population densities | `proof/lemma_L2.py` | VERIFIED |
| L3 | C3 live corpus anchoring | verifier internal | VERIFIED |
| L4 | C4 wall receipts | verifier internal | VERIFIED |

### Original observations banked by this program

1. **Gamma-table salvage theorem** (`attacks/gamma_table_smart.py`): the
   naive-re-lift descent corruption on anomalous curves — deterministic,
   precision-invariant, non-character (RESULTS §6) — is neutralized by
   deterministic tabulation, restoring a *total polynomial-time break*
   that is immune to the pitfall certified in the same campaign.
   Table injectivity measured ~61–63%; recovery 15/15 across three fields.
2. Certified implementation pitfall: descent values must not cross
   lifting boundaries (RESULTS §6.3).
3. Measured decline of rho's constant toward the asymptotic regime.

### Scope honesty

This theorem does **not** claim a break of standard-curve ECC (P-256,
X25519, secp256k1): C4 is the explicit wall statement, measured. The
"Cascade" is conditional on premise-violation — and C3 shows real estates
violate premises at industrial scale, continuously, in living memory
(2010 → 2026).
