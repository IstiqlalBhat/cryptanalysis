# CVE CANDIDATE PACKAGE — ready for CNA submission

> **Disclosure status (2027-01-01):** coordinated-private path RECOMMENDED
> and initiated (PVR requested, high-level notice sent). Repository
> publicity preceded formal filing — documented knowingly; findings remain
> reporter-priority via commit-timestamps. This file = the private-
> disclosure payload; DO NOT circulate as a coordinated advisory until
> GHSA/CVE IDs exist.


*Prepared 2027-01-01 by Istiqlal Aurangzeb (@IstiqlalBhat).
All findings independently verified from published artifacts (npm registry
tarball, PyPI wheel, official spec text, vendor libraries) — see
EXECUTED-PROOF section. Honesty-calibrated severities throughout.*

---

## Submission #1 — bip-schnorr lift_x conformance defect

| Field | Value |
|---|---|
| Package | `bip-schnorr` (npm) — version **0.6.7** (latest; no fixed release exists) |
| Weekly installs | **45,649** (npm registry, 2026-12-31) |
| Repository | github.com/gugfl/bip-schnorr (actual: guggero/bip-schnorr) |
| Defect locus | `src/math.js`, function **`liftX()`** (~lines 56–71) |
| Standards violated | **BIP-340** §Query: *lift_x — "Fail if x ≥ p"* (mandatory algorithm step) |
| Weakness class | **CWE-20** (Improper Input Validation) — spec-conformance |
| Suggested CVSS v3.1 | **3.1 (LOW)** — AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N |

### Executed proof (this session, node with genuine registry tarball)

```
Test 2: math.liftX(int32Buffer(p + 1))   // p = secp256k1 field prime
        → ACCEPTED; affineX = 1          // alias of canonical x = 1
        Spec-mandated behavior: FAIL ("Fail if x ≥ p")
```

Also confirmed: `verify()`/`batchVerify()` reach `liftX` with only a
32-byte *length* check (`check.js: checkVerifyParams`) — no range check
anywhere in the call path (verified by reading the actual published
`check.js:26–31, 77–81`).

### Impact (honestly calibrated)

Accepted out-of-range key encodings produce *aliasing* identities:
`liftX(x)` for `x ∈ [p, 2²⁵⁶)` silently substitutes `x mod p`. Practical
exploitability is bounded: for a random key, the only 32-byte-encodable
illegal alias (`x + p < 2²⁵⁶`) requires canonical `x < 2²⁵⁶ − p ≈ 2³³`
(per-key probability ≈ 2⁻²²³), so **mass double-registration is not
feasible**; the operative impacts are:

1. **Interop divergence**: spec-compliant Schnorr verifiers
   (rust-libsecp256k1, `@noble/curves` — both implement the `x ≥ p`
   failure) REJECT byte-encodings bip-schnorr accepts → **multi-verifier
   validity split-brain** (e.g. a Node service validating with
   bip-schnorr disagrees with a Rust consensus layer on the same
   (pk, msg, sig) triple).
2. **Duplicate-identity registrations** in systems keying trust on
   32-byte pubkey strings (allow-lists, checkpoint registries) are
   possible only against *chosen/painted* small-x keys.
3. Protocol-hygiene: non-canonical acceptance widens the
   malleability surface in multi-party (MuSig) flows which share this
   liftX (via `src/mu-sig.js`).

### Reference-style PoC (compact; runs against `npm i bip-schnorr@0.6.7`)

```js
const BS = require('bip-schnorr');
const math = require('bip-schnorr/src/math');
const p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const buf = (n)=>Buffer.from(n.toString(16).padStart(64,'0'),'hex');
const P = math.liftX(buf(p + 1n));      // spec: must THROW; instead:
console.log(P.affineX.toString(16));    // → "1"  (aliased canonical key!)
```

### Suggested fix

In `liftX()`, immediately after `const x = convert.bufferToInt(Px);`
add:

```js
if (x >= p) throw new Error('x >= p');  // BIP-340: fail if x ≥ p
```

plus a regression vector using `x = p+1`.

### Unfiled-status evidence

- OSV `POST /v1/query {"package":{"name":"bip-schnorr","ecosystem":"npm"}}`
  → **zero advisories** (queried 2026-12-31)
- GitHub Security Advisories for the repo: none referencing liftX/range
- Existing repo issue #32 covers auxRand deviation — a *different* finding

### Reporter / credit

Istiqlal Aurangzeb — istiqlal1234@gmail.com — @IstiqlalBhat

---

## Submission #2 (secondary) — pycardano CIP-8 verify() contract defect

| Field | Value |
|---|---|
| Package | `pycardano` (PyPI) **0.19.1 – 0.19.2** (latest) |
| Downloads | 59,050/month (pypistats, 2026-12-31) |
| Defect locus | `pycardano/cip/cip8.py` — `verify()` extended-key branch (lines ~192–200) |
| Weakness class | **CWE-755** (improper handling of exceptional conditions) |
| Suggested severity | **LOW–MEDIUM (availability of authentication paths)** |

### The code (verbatim, published 0.19.2)

```python
if len(verification_key) > 32:
    vk = BIP32ED25519PublicKey(
        public_key=verification_key[:32], chain_code=verification_key[32:])
    vk.verify(signature=decoded_message.signature,
              message=decoded_message._sig_structure)   # ← return DISCARDED
    signature_verified = True                            # ← hardcoded
else:
    signature_verified = decoded_message.verify_signature()
```

### Empirically established semantics (this session)

- `BIP32ED25519PublicKey.verify` delegates to PyNaCl `crypto_sign_open`,
  which **raises** `BadSignatureError` on tampering (no False-return
  exists — proven by direct binding probe).
- Consequently: a tampered attacker-supplied signature makes
  `cip8.verify()` **escape an exception** rather than return the
  documented `{"verified": False}` dict; the plain-key branch returns
  a proper dict (contract asymmetry).
- Forged-signature acceptance is *not* possible via this path (the
  exception carries the security burden) — this is the honest,
  **availability-of-authentication** defect: wallet-signature-verification
  services (CIP-30 `signData` consumers: allowlists, bot-gating,
  webhook verifiers) suffer attacker-triggerable 500s/batch aborts.

### Executed PoC trace (VALIDATED, with branch-routing precision)

```
sign(challenge, ExtendedSigningKey(96B)) → dict {signature, key}
NOTE: default sign() emits a 32-byte x-only COSE key → routes the PLAIN branch.
The extended branch (lines 192–200) triggers when verification_key.len > 32,
i.e. BIP32-ED25519-style 64-byte OKP-x keys (pub ‖ chain-code) — the exact
key-format CIP-30 extended wallets present.

Validation (branch forced with 64B-class x):
  verify({tampered signature, 64B-class key})
    → raises nacl.exceptions.BadSignatureError
      "Signature was forged or corrupt"
  (documented contract: dict containing "verified": False)

Confirmed additionally by direct semantic probe of the underlying binding:
  nacl.bindings.crypto_sign_open → RAISES on tamper (never returns False),
  so the discarded-return/hardcoded-True line relies wholly on exception
  flow — breaking the function's own return contract for the extended path.
```

### Suggested fix

```python
try:
    vk.verify(signature=..., message=...)
    signature_verified = True
except BadSignatureError:
    signature_verified = False
```
(+ regression test: tampered signature through the extended branch.)

### Unfiled-status evidence

OSV query `pycardano` → zero advisories; repo security-advisories API →
none; defect introduced by PR #477 (2026-01-25), shipped v0.19.1+.

---

## Where to file (channels, with reason)

1. **bip-schnorr**: repository Security-Advisory draft (Private
   vulnerability reporting on GitHub) → GHSA + CVE via **GitHub CNA**
   (fast lane for npm OSS; coordinators annotate CWE/CVSS).
2. **pycardano**: same GHSA route; alternatively MITRE web-form
   (CVE Program "Request a CVE ID" for open-source, non-CNA orgs) —
   slower (days-weeks).
3. Community courtesy: file an upstream issue linking the advisory
   draft post-notification, per package norms.
