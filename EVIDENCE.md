# EVIDENCE — the internet fragility dossier

*Compiled 2026-12-31. Two evidentiary streams: (A) laboratory receipts produced
inside this repo (measured, reproducible), (B) the verified 2024–2026 global
vulnerability corpus assembled by a multi-agent audit (sources cited).*

---

## 1. Thesis

> The mathematics of elliptic-curve cryptography on standard curves is intact —
> and that is precisely why it keeps being dangerous: nearly every real
> compromise flows from mathematical FAULT-CLASSES being satisfied by accident
> (bad curve hygiene, unvalidated points, bent nonces), not from broken curves.
> The vulnerable "curve class that should never have been used" is not a myth —
> it is a recurring operational accident, and 2026 supplied fresh specimens.

## 2. The 2026 live corpus (Stream B — verified via advisories/vendor docs)

| Date | Asset | Pit class | Status | Impact |
|---|---|---|---|---|
| 2026-01 | [`elliptic` (npm) CVE-2025-14505](https://osv.dev/GHSA-848j-6mx2-7j84) | RFC6979 nonce truncation → key recovery | **UNFIXED (all ≤ 6.6.1)** | JS backbone of Bitcoin/Ethereum tooling (dep of `secp256k1@5.0.2`) |
| 2026-06 | [Espressif AR2026-006](https://documentation.espressif.com/AR2026-006_Security_Advisory_Concerning_ECDSA_Secure_Boot_Issue_in_ESP32-H2_ESP32-C5_ESP32-C61_ESP32-P4_ESP32-S31_EN.pdf) | **ROM-level** ECDSA `(r,s)` range-check missing → invalid sigs accepted | **LIVE in silicon** (5 families: H2/C5/C61/P4/S31) | secure-boot bypass; est. 10⁷–10⁸ affected-revision units; silicon-only true fix |
| 2026 | [wolfSSH CVE-2026-16516](https://www.wolfssl.com/docs/security-vulnerabilities/) (critical) | **Host-key curve not bound to negotiated algorithm** — MITM swaps curve | fixed 1.6.0, propagation ongoing | the "wrong curve accepted" seam, deployed |
| 2026 | [wolfSSL CVE-2026-154344](https://www.wolfssl.com/docs/security-vulnerabilities/) | point-cache keyed by coords ignoring curve id → cross-curve poisoning | fixed 5.9.6 | CurveBall-cousin at cache seams |
| 2026-07 | [Coldcard RNG build fault](https://rekt.news/coldcard-rekt) (`#ifndef` killed RNG) | effective keyspace ~40 bits (enumerable DLP) | live-aware, irreversible for already-generated seeds | **$130M+ / 2055 BTC drained by coordinated sweeps** |
| 2024– | [python-ecdsa CVE-2024-23342](https://osv.dev/GHSA-wj6h-64fc-37mp) | Minerva timing leak (P-256 sign/keygen/**ECDH**) | **PERMANENT ADVISORY, never patched** | migration-only remediation |
| 2026-11 | [curve25519-dalek RUSTSEC-2026-0620](https://osv.dev/RUSTSEC-2026-0620) | wrong scalar-mul results on attacker-chosen points (AVX-512) | fixed 4.1.4/5.1.0 | freshness indicator: X25519 stacks also bleed |
| 2026-09 | [Liquid Network](https://rekt.news/liquid-network-rekt) | verification-cache collision → 4000 unbacked L-BTC | — | $320M peg-out |
| 2026-10 | [Binance signing-service breach](https://rekt.news/binance-rekt) | bulk pre-signed nonces 18,914,775–824 (replay window) | — | $6.43B |

Trend (2024–2026): "valid signature ≠ authentic intent" seams dominate the
losses; textbook nonce-lattice events are back (elliptic 2026); the
curve/parameter *binding* class (wolfSSH/wolfSSL) is resurgent exactly where
this repo's audited fault classes predict it.

## 3. The December 2026 worldwide scare (Stream B, earlier verified)

Timeline preserved in section 4 of the historical research: NSA advisory
(2026-12-01), CISA/ONCD joint statement (12-02), Chrome P-256-distrust plan
(2027-03-15), NIST accelerated-deprecation pledge (12-03). Anthropic's
published ECC work concluded *no* curve break; the opacity is the risk.

## 4. Laboratory receipts (Stream A — this repo)

Each global pit-class above maps onto a fault demonstrated here with
self-written code and public-key verification:

| Global pit | Lab demonstration | Receipt |
|---|---|---|
| Smooth/tiny-order groups (subgroup/small-key races) | Pohlig–Hellman total break, 0.2 ms, pubkey-verified | `campaigns/` D1 |
| Pairing-friendly curves of careless embedding degree | MOV transfer break, end-to-end | `attacks/mov_break_final.py` |
| "Whatever curve the peer presents" (wolfSSH-class) | anomalous-curve hunt + Smart-descent verification & the certified naive-re-lift pitfall (precision-invariant, non-character corruption) | `attacks/smart_attack.py`, RESULTS §6 |
| Legacy curves keeping GMACS busy | measured rho √n scaling + petahertz extrapolation | RESULTS §2 |

The audited invariants that real curves must satisfy — and DID satisfy
(secp256k1 |D|=3 h=1, P-256/X25519 no small CM, Hasse-consistent orders,
embedding > 500) — are the quiet moat protecting the planet from the same
families at internet scale.

## 5. Blast-radius arithmetic (Stream A constants × Stream B populations)

- Measured rho: 1.75 M ops/s on a laptop core; P-256 ⇒ ~10²⁵ CPU-years:
  the MATH perimeter holds at consumer scale — *until* quantum (2030/2035
  deprecation windows per NIST IR 8547).
- ROM-level validation hole + 10⁸-device fleet ⇒ silent bypass risk priced
  in silicon generations, not patch cycles.
- `elliptic` npm unfixed + transitive ubiquity ⇒ the current best candidate
  for a "one library drags the industry" cascade.

## 6. Doctrine (what to do Monday morning)

1. Bind curves: verify the curve of EVERY peer key against the algorithm's
   intended group (wolfSSH/wolfSSL lesson); reject custom parameters.
2. Validate points: on-curve + subgroup + [n]P=O on every ECDH input
   (2024-48930 lesson), including compressed and edge encodings.
3. Treat nonces as national treasure: RFC 6979 + hedged randomization +
   constant-time division (Minerva lesson); pin `elliptic` ≥ fixed release
   the day one ships, or migrate to audited alternatives now.
4. Parameter agility is debt: ROM/licensed curve code ages into silicon.
5. Assume the O(∛n) rumor matures: keep P-384/X448 or hybrids for assets
   with decade horizons (matches CIRG/NSA/NIST guidance).

---

*Reproducibility: all Stream-A numbers regenerate from the committed scripts;
Stream-B links resolve to advisories, vendor documents, and postmortems as of
2026-12-31.*
