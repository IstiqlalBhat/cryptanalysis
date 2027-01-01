# HANDOFF — Cryptanalysis repo (for Codex audit continuation)

**Repo:** github.com/IstiqlalBhat/cryptanalysis — public, 30 commits, HEAD `d5809ee`
**Stack:** Python 3.10+ stdlib-only (core/), Node 24 for JS tests. No CI yet.

## State
- Session artifacts: EC lab (core/), attacks (attacks/), 12 chronicle docs (*.md), 3 external audits addressed.
- Codex round-1 verdict accepted; round-1 fixes committed (`b7e779c`); round-2 (fund-driver serialization: CompactSize + sighash suffix + seq coercion) committed & vector-verified (`d5809ee`).
- Auditor was mid-flight verifying remaining "verified" demos when blocked; their last report said clean-clone gate STILL fails at latest commit (contradicts our local sync — needs re-run).

## Outstanding (Codex to verify/finish)
1. ~~Clean-clone gate~~ **RESOLVED (99e426c):** audit_struct now exit-0 (line-116 dict-wrap TypeError fixed); elliptic_cve_recovery has --quick gate mode (CVE_GATE=1), exit-0 in ~5min with one verified recovery. Full fresh-clone sweep of remaining scripts (campaign_rho2, crackwave, extract_real_key, real_mainnet_hunt, real_world_test) still to run under same gate protocol.
2. **Fund driver** — serialization layer verified locally (see README STATUS row); still never live-fired end-to-end (external funding blocker). Audit remaining paths (parse_txid_inputs, crime/sweep composition) if bandwidth.
3. **Remaining demos re-verification** —separate working vs illustrative: hybrid MOV (23/23 + 300 stress OK), standalone MOV (illustrative, known 2-primary loss), Smart driver (pitfall-demo — naive-lift corruption IS the finding; coherent-walk 12/12; Hensel future), gamma-table (relabeled O(p), not polynomial).
4. **Frobenius law** — derivation + dual-instrument evidence in PROOF_OF_LAW.md; formal proof writeup open (sigma-conjugation argument sketched, (kz)^5 cross-term mechanism).
5. **CVE filings pending** — payloads ready in CVE_SUBMISSIONS.md + clipboard (bip-schnorr lift_x BIP-340 conformance; pycardano CIP-8 extended-branch contract). BOTH OSV/NVD-verified unfiled at 2027-01-01. Waiting on human to submit via GitHub PVR forms (repo private→public toggled already).
6. **MetaMask/Tenex lockfile finding** (PRODUCT_MAP.md) — elliptic@6.6.1 resident via 12 consumers; currently dormant on main secp256k1 flows (width-inert).

## Conventions
- Don't cite Codex in doc updates; author voice = Istiqlal.
- Absolute paths forbidden (regression history); gitignore whitelist handles curves2.json.
- Claim-grading taxonomy in README STATUS table governs all new docs.
- Real key in attacks/REAL_KEY_PROOF.json is intentionally public (historical, drained, handling-note present).

## Working agreements
- Every fix accompanied by vector/assert-level verification, not just grep.
- Publish/amplify only post-GHSA; private-first etiquette logged in CVE_SUBMISSIONS.md header.
- Target hygiene: repo must stay target-name-free (scrubbed twice already; zero-tolerance).
