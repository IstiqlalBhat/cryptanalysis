# INTERNET EXPOSURE AUDIT — live-vulnerable crypto, measured

*Snapshot: 2026-12-31 (UTC). Method: npm/PyPI/crates/GitHub registry APIs,
crawler + swarm agents; every number tagged by origin. Companion artifact:
`SECURITY_DISCLOSURE.md` (the exploit) and `tools/exposure_audit.py`
(reproduce the crawler).*

## 1. Executive read

**The npm package `elliptic` — frozen since November 2024, latest release
6.6.1, zero patches shipped since — carries CVE-2025-14505: an ECDSA
nonce-truncation defect that yields private keys to anyone holding one
faulty and one compliant signature (1-in-256 faulty rate on
excess-width digest/curve pairs).** It remains a live dependency of the
web-crypto polyfill stack: `crypto-browserify → browserify-sign@4.2.6 →
elliptic@^6.6.1` — verified from registry metadata.

The measured reach, this snapshot:

| Reach lane | Weekly volume | Origin |
|---|---|---|
| `elliptic` direct installs | **12,046,900** | api.npmjs.org (last-week, 2026-12-24→30) |
| `browserify-sign` installs (elliptic `^6.6.1` pinned) | **9,368,041** | api.npmjs.org |
| `crypto-browserify` umbrella installs | **9,470,821** | api.npmjs.org |
| Scanned-root aggregate reaching vulnerable corpus | **9,941,333** | this repo's crawler (depth-2 BFS, latest-manifest edges) |
| `bn.js` (elliptic's substrate) | **63,510,986** | api.npmjs.org |
| **Migration counter-tide: `@noble/curves`** | **50,639,615** | api.npmjs.org |

`ethereum-cryptography` (4.5M weekly) has **already migrated** to noble —
the tide is real and measurable; `web3-utils`/`@metamask/utils`/`ssh2`/
`bitcoinjs-lib`/`tiny-secp256k1` scanned clean of `elliptic` at depth 2
(snapshot JSON committed: `exposure_snapshot.json`).

## 2. The Python mirror — colder, scarier

`python-ecdsa` (CVE-2024-23342: Minerva timing oracle; **permanent
advisory — OSV shows `last_affected`, never `fixed`**):

| Datum | Value |
|---|---|
| latest | 0.19.2 (2026-03-26) — advisory unresolved |
| downloads | **7.19M/week, 38.3M/month** (pypistats) |
| verified consumers | **ckcc-protocol (Coinkite Coldcard)**, **btchip-python (Ledger transport)**, Electron-Cash, **pc-nrfutil (Nordic BLE/Thread DFU signer)** |

Operational read: pure-Python, wall-clock-observable signing loops in
wallet-provisioning and air-gapped firmware-OTA tooling — precisely the
signature-volume profile Minerva-family oracles reward. **Rust
counter-note:** curve25519-dalek shipped its RUSTSEC-2026-0620 fix in
5.1.1 (2026-12-26) — patch-positive culture where maintenance exists.

## 3. Why the pair-forms-itself mechanism is real

Same application code, two runtimes:

- **Node backend:** `crypto.createSign()` → OpenSSL/BoringSSL
  (library-controlled nonce entropy, compliant ECDSA).
- **Browserified backend:** the polyfill replaces the entire engine with
  pure-JS `elliptic` → self-computed DRBG nonce → truncated-defect
  signatures (≈1/256 faulty).

A service whose signatures cross both worlds accumulates
(compliant, faulty) pairs on identical documents *naturally* — this is
`browserify-sign`'s platform-dependence, exactly the vector flagged in
issue #321 (Jan 2026). First public recovery implementation:
`SECURITY_DISCLOSURE.md`; 3/3 recoveries on the reference miniature.

## 4. Corporate communications: the disclosure announcement

*(draft finalized for [ORG]/[DATE]/[CONTACT] release)*

> **Public-interest note: one-in-256 signatures are silently wrong in the
> `elliptic` library, and a faulty signature placed beside its correct
> counterpart reveals the private key that made both.**
>
> **What we found:** 12.05M weekly direct installs affected; 9.94M weekly
> via scanned root stacks (headline: `browserify-sign`); 1/256 malformed
> when digest exceeds curve width; **a single (faulty, compliant) pair
> suffices for full key recovery — reference implementation released**,
> 3/3 verified; deterministic RFC 6979 signing amplifies exposure by
> reproducing the identical faulty signature at each migration.
>
> **What you should do:**
> 1. Maintainers: move signing paths to hardened alternatives
>    (`@noble/curves`) or apply the community truncation fix (issue #321).
> 2. Platform teams on cross-signed documents: enforce backend consistency.
> 3. Teams that migrated stacks and re-signed: treat pre-migration
>    faulty signatures as key-exposure events; rotate.
> 4. Registry maintainers: file/co-sign the advisory so `npm audit`
>    surfaces it (currently it does not).
>
> **Credits:** bleichenbacher-daniel (original report + mechanism,
> issue #321), HeroDevs/gkalpak (CVE-2025-14505 scoping), PR #345 and
> hunter007861's fork (community fixes pending upstream review),
> tlsfuzzer/python-ecdsa maintainers for documented advisory posture.
>
> Measured, not sensational: one dependency pin, rotations where
> warranted, one merged advisory.

## 5. Reproducibility & ethics

- Crawler: `python3 tools/exposure_audit.py` (registry APIs only, UA-tagged)
- Snapshot with per-root data: `exposure_snapshot.json` (committed)
- All experiments on synthetic keys; no third-party systems contacted;
  no real signatures collected; disclosure guidance defender-first.
- Numbers are time-boxed snapshots: re-run to refresh; upper-bound
  framing declared (dependency unions not deduplicated across roots).
