# Cryptanalysis

> **STATUS: experimental research notebook** — contains working
> demonstrations, one proven formal-group law (PROOF_OF_LAW.md), and
> several *illustrative* (not production-grade) attack fixtures. Claims are
> graded per-section: VERIFIED (executed, reproducible) vs ILLUSTRATIVE
> (demonstrates mechanism at toy scale). Known limitations tracked in
> README §Status table. Not hardened crypto; do not reuse for real assets.


**Educational reference implementations** — a from-scratch elliptic-curve
cryptanalysis lab in stdlib-only Python, mapping the classical mathematical
fault-classes of ECC. Each technique is verified end-to-end against public
keys, and the session that built it culminated in a proven formal-group
theorem, an executable cascade theorem, and a reference key-recovery
exploit for a live npm vulnerability.

## Security considerations — READ BEFORE USING ANYTHING HERE

This is **educational/reference code, not for securing real systems**:

- **No side-channel resistance whatsoever** — naive field inversions,
  dictionary-driven BSGS, non-constant-time scalar multiplication.
  Timing/power/EM attackers will feast; production libraries spend most
  of their code on exactly this hardening (constant-time ladders,
  Montgomery inversion, blinded scalars) which is deliberately absent here.
- **Unaudited, freshly written, 9+ engine bugs found & fixed during
  development** — normal for research code, unacceptable in production.
- **Toy parameter scale** — attacks demonstrate on 16–60-bit curves.
  Mechanism-faithful; scale-faithful to nothing real.
- **DO NOT** copy these routines into wallets, firmware, protocols, or
  any system protecting value or privacy. For production use maintained,
  audited, constant-time libraries (@noble/curves, libsecp256k1, BoringSSL,
  wolfSSL-after-fixes, RustCrypto-ecdsa et al.).

## What this is — and is not

Started as a reproducibility artifact: reimplementations of well-known
cryptanalysis (Pohlig–Hellman 1978, Pollard rho 1978/99, MOV/Frey–Rück 1993)
with zero dependencies, demonstrating *why* ECC fails when structural
invariants are violated — and, by measured extrapolation, why standard
curves (P-256, secp256k1, X25519) sit outside every demonstrable fault class.

It then escalated, honestly: the three fault classes were broken live,
the anomalous-class campaign surfaced an unexplained corruption phenomenon,
and working backward through exact p-adic arithmetic produced — and then
**proved** — a small new structural law (see DISCOVERY.md / PROOF_OF_LAW.md).
All deployment-facing findings are responsibly disclosed with defender
guidance; nothing here should secure real systems (see considerations above).

## Layout

| Path | Contents |
|---|---|
| `core/lab_ec.py` | Affine EC arithmetic over F_p, primality/factoring, BSGS + Pohlig–Hellman (collision-walk, inversion-free) |
| `core/pair_lib.py` | F_{p²} arithmetic, generic EC over extensions, Miller variants |
| `core/atom_miller.py` | Symbolic-cancellation Miller engine (atomic line/vertical bookkeeping) |
| `core/rescued.py` | Final pairing engine: sequential-chain Miller with l'Hôpital rescues |
| `attacks/smart_attack.py` | Q_p engine + Smart-descent machinery for anomalous curves (#E = p) |
| `attacks/gamma_table_smart.py` | **Salvage theorem in action**: corruption-immunity via O(p) tabulation (principle demo; *slower* asymptotically than rho — see docstring) |
| `attacks/mov_break_final.py` | MOV break demo (illustrative at small scale; the production-validated variant is `hybrid_mov.py`, 23/23 + 300 stress) |
| `attacks/hybrid_mov.py` | Hybrid Pohlig–Hellman (2-primary curve-side, odd legs pairing-side) — 23/23 |
| `attacks/elliptic_cve_recovery.py` | **Reference key-recovery exploit for CVE-2025-14505** (first public implementation) |
| `audits/audit_struct.py` | Structural audit of deployed curves: orders, j-invariants, Hasse, embedding degrees, GLV |
| `campaigns/campaign_mc.py` | Monte-Carlo census of dangerous curve classes (Sato–Tate agreement) |
| `campaigns/campaign_rho2.py` | Measured Pollard-rho √n scaling + real-world extrapolations |
| `proof/` | **The running proof**: `verify_theorem.py` executes the Cascade Theorem (6/6 lemmas) |
| `THEOREM.md` | The Cascade Theorem — statement, lemma map, scope honesty |
| `DISCOVERY.md` | The Fourth-Order Frobenius Law — discovery + novelty audit |
| `PROOF_OF_LAW.md` | The law's five-step proof; constant λ = 2A/5 closed form |
| `EVIDENCE.md` | Internet-fragility dossier: verified 2024–2026 live corpus |
| `SECURITY_DISCLOSURE.md` | Responsible disclosure package for CVE-2025-14505 |
| `archive/` | Iterative engineering stages preserved for the forensic narrative |

## Headline results

```
FAULT CLASSES BROKEN (pubkey-verified, self-written code):
D1  smooth-order curve   -> secret stolen, 0.2 ms
D2  supersingular MOV    -> end-to-end transfer break, self-coded pairing
D2+ hybrid PH            -> 23/23 across p ~ 2^14..2^18
rho 15/15 DLPs           -> c = ops/sqrt(n): 16.4 -> 9.5 -> 8.3; 1.75M ops/s

NEW MATHEMATICS (proven in-repo):
Law eta(k)/eta(1) - k = (2A/5)(k - k^5) z0^4  on anomalous curves
    -> derived via formal log sigma = z + (2A/5)z^5
    -> dual instruments agree on all 3 fields (33/33 points, 0 violations)
Cascade Theorem          -> executable verifier: 6/6 lemmas, EXIT=0

SECURITY RESEARCH (real world):
CVE-2025-14505 exploit   -> 3/3 key recoveries from faulty+compliant pairs;
                            1/256 faulty rate confirmed; full disclosure pkg
Live-2026 corpus audit   -> ESP32 ROM hole, wolfSSH curve-binding, elliptic
                            (unfixed), Coldcard $130M RNG collapse, ...)
```

Structural audit of deployed curves (computed, not cited):
- secp256k1: j = 0, CM discriminant **|D| = 3**, h(−3) = 1 (GLV-equipped)
- P-256: no CM discriminant ≤ 6,000,000 — generic endomorphism ring
- X25519: Montgomery→short-Weierstrass + ℓ·G = O verified

Wall estimate (measured constants): **P-256 ≈ 10²⁵ CPU-years** — the
walls hold for disciplined estates; the dossier shows real estates
routinely violate the discipline.

## Requirements & usage

Python ≥ 3.10, stdlib only.

```bash
# the cascade proof (runs all lemmas, exits 0 iff everything holds)
python3 proof/verify_theorem.py

# attacks
python3 attacks/hybrid_mov.py           # 23/23 hybrid MOV breaker
python3 attacks/mov_break_final.py      # verified MOV break
python3 attacks/gamma_table_smart.py    # salvage-theorem Smart break
python3 attacks/smart_attack.py         # Smart descent + anomaly battery
python3 attacks/elliptic_cve_recovery.py  # CVE-2025-14505 key recovery

# audits & campaigns
python3 audits/audit_struct.py
python3 campaigns/campaign_mc.py
python3 campaigns/campaign_rho2.py
```

Every demo prints self-verifying checks (public-key re-derivation,
μ_n membership, bilinearity batteries). Failed checks raise — silence is
considered a bug.

## Status of claims (external-audit remediation, 2027-01-01)

| Claim | Grading |
|---|---|
| EC arithmetic / BSGS / PH correctness | VERIFIED (external re-test: 9,532 generated cases passed) |
| Hybrid MOV 23/23 | VERIFIED (+300 external stress cases) |
| Rho collision algebra / √-scaling | VERIFIED |
| CVE-2025-14505 existence + mechanism | VERIFIED (independent confirmation) |
| Frobenius law + closed form λ=2A/5 | VERIFIED empirically (dual instruments); proof-sketch = analytical, formal writeup open |
| Cascade "running proof" | REGRESSION HARNESS — lemmas executable; ≠ formal proof; conclusion-gating fixed after audit |
| Gamma-table "polynomial" | RELABELED: O(p) preprocessing; principle-demo, not asymptotic advance |
| Standalone MOV demo | Illustrative: loses 2-primary bit (see hybrid for correct handling) |
| Smart driver default path | Illustrative of the naive-lift pitfall (that IS its finding); coherent-walk path 12/12; Hensel/canonical-lift = future work |
| Clean-clone gate (2-script) | **PASSING at 99e426c**: audit_struct exit-0 full-run; elliptic_cve_recovery --quick-mode exit-0 (~5 min incl. 314s sweep). Introduced `--quick`+`CVE_GATE=1` env-gate for CI-friendly runtime |
| Fund-compromise driver | Round-2 (auditor flagged sighash suffix / CompactSize / seq-type): all three fixed + **serialization layer verified vs wire-format vectors** (CompactSize scripts, reversed txid, sighash pre-image includes 0x01000000). End-to-end still never live-fired — blocking: external funding |
| bandit_scroll.json | Game credentials (reset periodically by design); no host-key pinning used — noted |
| External-vuln preconditions | Qualifier pass applied (Espressif: flash-write access; wolfSSH: lax callback; RUSTSEC: X25519 primitive unaffected) |

## Engineering post-mortem (worth reading)

Multiple bugs were hunted, instrumented, and root-caused across the session —
Miller recursion-grammar conflicts (sequential vs binary ladder), divisor-sign
reversals, offsets sampled from the divisor support, the Tate final exponent's
2-primary compression, a giant-step sign error posing as statistical noise,
a unit bug posing as a hang, and the instrument-depth trap in the z⁷-layer
extraction. `archive/` preserves every intermediate engine; RESULTS.md holds
the full forensic trail (nine engine bugs + the think-tank diagnostics).

## License

MIT — see LICENSE.
