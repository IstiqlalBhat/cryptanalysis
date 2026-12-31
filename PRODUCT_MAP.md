# PRODUCT MAP — named products carrying the live ECC vulnerabilities

*Built 2026-12-31 by a three-swarm crawl (GitHub dependents graph, app-layer
manifest/code search, Python-side census). Evidence basis: public manifests,
repo code-search, registry metadata — see caveats. Companion to
`INTERNET_EXPOSURE.md` (volume) and `SECURITY_DISCLOSURE.md` (exploit).*

## Exposure grading used here

- **RESIDENT** — vulnerable library verifiably present in the product's
  dependency/bundle (defect physically shipped)
- **ACTIVE-TRIGGER** — additionally, the product's curve/hash/API combo
  belongs to regimes where the defect actually fires (for CVE-2025-14505:
  digest/draw bit-widths exceeding the curve's order bit-length, e.g.
  P-521+SHA-512, secp224r1+SHA-256 msg-side, or prehash-API feeds;
  plain secp256k1 + 32-byte keccak digests are inert-by-width —
  the defect rides along until a wider-digest path activates)
- **HOST-SIDE TIMING (Minerva class)** — CVE-2024-23342: exposure needs
  only *private-key signing volume*; every signing loop is potential signal

## Tier A — consumer/enterprise products with RESIDENT elliptic (CVE-2025-14505)

| Product (owner/repo) | What it is | elliptic state | Grade |
|---|---|---|---|
| **MetaMask/metamask-extension** (13.62.0) | Flagship consumer self-custody wallet | `elliptic ^6.6.1` direct + `crypto-browserify ^3.12.0` + `@noble/curves` co-resident | RESIDENT; keccak/32B main paths WIDTH-INERT — legacy/alternate-digest paths trigger |
| **EOSIO/eosjs** (1,417★) | EOS transaction SDK embedded in third-party wallets | exact `6.5.4` pin, `.sign()` invocation sites confirmed in crypto module | RESIDENT + SIGNING (trigger depends on curve/hash of chain configs) |
| **binance-chain/javascript-sdk** (399★) | BNB-chain tx signing for integrations | `^6.6.1` caret, direct EC import in `src/crypto` | RESIDENT + SIGNING |
| **hyperledger/fabric-sdk-node** (788★) | Enterprise consortium client (endorsement signing) | `^6.5.4` in CryptoSuite ECDSA paths; **repo archived ⇒ frozen vulnerable lineage** | RESIDENT + SIGNING (P-256+SHA-256: width-inert mainline; prehash paths trigger) |
| **tronscan/tronscan-frontend** | Tron explorer/web wallet | `^6.4.0`; elliptic found inside SHIPPED bundles, 28 `.sign(` sites | RESIDENT + SIGNING (bundled evidence) |
| **MyEtherWallet/MyEtherWallet** | Web wallet (1,592★) | indirect arrival via ENS/enkrypt stack | RESIDENT (indirect) |
| **trezor/trezor-suite** (1,102★) | HW-wallet companion suite | `6.6.1` manifest pin, textual hits, THP protocol homegrown | RESIDENT (role legacy/unclear) |
| **Creit-Tech/xBull-Wallet** | Stellar browser/ext wallet | `crypto-browserify ^3.12.0` POLYFILL-ONLY (no noble twin) | RESIDENT — cleanest single-track polyfill exhibit |
| **airgap-it/airgap-vault** | AIR-GAPPED cold-storage companion | `crypto-browserify 3.12.0` polyfill-only, key-holder UI | RESIDENT (offline signer!) |
| **CityOfZion/neon-wallet**, **wanderwallet/Wander**, **digitalcredentials/learner-credential-wallet** (gov/edu credential wallet), **DePayFi/widgets** | wallet UIs / credential-signing / payment widgets | CB pins across manifests | RESIDENT |

## Tier B — HOST-SIDE Python signers (CVE-2024-23342, Minerva class)

| Product | Role | Why it matters |
|---|---|---|
| **Electron-Cash** (v4.4.7, rel. 2026-12-29) | BCH wallet, per-send signing loops | `ecdsa>=0.9` in runtime requirements: continuous private-scalar sign volume = textbook Minerva prey; shipped 2 days before this audit |
| **Coldcard ckcc-protocol + firmware tooling** | HW-wallet host CLI + `signit.py` release signer | vendor release-signing key lives host-side in python-ecdsa paths |
| **bitcoin-core/HWI** (v3.2.0) | cross-vendor wallet bridge (Coldcard/Trezor/BitBox02/Ledger drivers) | aggregated `ecdsa` call-sites across vendors — one audit point, many devices |
| **apple/app-store-server-library-python** | App Store server SDK | `import ecdsa` for promo-offer signing — **undeclared dependency** (SCA scanners miss it), merchant keys on server fleets |
| **solokeys/seedweed** | FIDO/WebAuthn key-seeding reference | secret-scalar derivation via python-ecdsa (stale 2020 release) |

## Tier C — heritage/legacy carriers

Ledger btchip-python (archived, still resolved via fork-tarball pins),
Nordic pc-nrfutil (archived, DFU signer lineage), ethers.js **v5.x**
(exact 6.5.4; v6 migrated), esptool/mcuboot/yubikey-manager
(**already migrated to `cryptography`** — the healthy contrast).

## What this map establishes

1. The vulnerable library physically ships inside **the largest consumer
   wallet on earth** (MetaMask) and dozens of named financial/identity
   products — *somebody's production code runs this nightly*.
2. Two independent maintenance states coexist: live products (Tier A/B)
   and frozen corpora (fabric-sdk-node, btchip, pc-nrfutil) whose
   vulnerable lineages will never self-heal.
3. The python-ecdsa fleet includes key-holder tooling for hardware
   wallets and an undeclared import inside an **Apple** server library —
   invisible to dependency scanners, present in signing loops.

## Drill-down: MetaMask extension (lockfile-verified topology, 2026-12-31)

From `yarn.lock` @ main (parsed in-session): elliptic **6.6.1** resolved via
12 consumers — `@metamask/auth-network-utils` (^6.6.1, DUAL-STACK: noble
^1.9.7 also present in same controller), `@ethersproject/signing-key`
(exact 6.6.1), `@toruslabs/eccrypto`+`metadata-helpers`, `@walletconnect/utils`,
`gridplus-sdk`, `secp256k1`, `tiny-secp256k1`, `create-ecdh`, `browserify-sign`
(via crypto-browserify devDep + node-stdlib-browser). Main vault/SRP/passkey/
backup controllers ride **@noble/curves** (27 consumers) — healthy.

**Activation verdict (width-analysis):** the K-side defect
(CVE-2025-14505) requires DRBG draws *longer than* the curve's
order-bit-length — i.e. P-521 (66-byte draws vs 521-bit n) or 224-family.
MetaMask's main flows are secp256k1 + 32-byte keccak (draw length = n bytes
exactly; RFC6979 needs no shift) ⇒ **defect resident but DORMANT on main
flows**. Realistic activation niches, ranked: (1) third-party Snaps
executing their own bundled crypto inside the extension
(snap-site templates demonstrably carry crypto-browserify); (2) satellite
stacks (Torus/social-login, WalletConnect partners, GridPlus companions)
forming cross-backend pairs on shared documents; (3) future code drift
adopting wider-width curves through polyfilled crypto.

## Method & caveats

Public manifests, repo code-search, registry APIs, dependents-page crawls;
star counts and versions as of 2026-12-31. Manifest presence ≠ executing
signing-path presence (bundler graphs would certify per-app); code-search
indexes lag; vendored/forked copies invisible; exposure grades are
deliberately conservative (width-inert vs trigger-active distinctions
stated, not implied).
