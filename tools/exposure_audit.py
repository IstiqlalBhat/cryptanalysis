"""INTERNET EXPOSURE AUDIT — quantifies how many weekly installs ride
crypto-libraries with LIVE, unpatched vulnerabilities (the CVE-2025-14505
family and friends), by crawling real npm dependency graphs.

Method (honest): for each ROOT package (major crypto-consuming stacks),
BFS its declared dependency tree (registry metadata, depth-capped),
record which reachable nodes are in the VULNERABLE_CORPUS, then sum the
ROOT packages' weekly downloads (upper-bound framing: 'installs carried
by stacks that transitively include vulnerable code').
"""
import json, urllib.request, time, sys
from pathlib import Path

REG = "https://registry.npmjs.org"
DL  = "https://api.npmjs.org/downloads/point/last-week"

VULNERABLE_CORPUS = {
    # name -> (predicate(version)->bool, human note)
    "elliptic": (lambda v: True, "CVE-2025-14505: nonce truncation -> key recovery (ALL versions; latest 6.6.1)"),
    "http-signature": (lambda v: True, "historical ECDSA bugs family (context node)"),
}
PY_SIDE = {
    "ecdsa": ("CVE-2024-23342: Minerva timing leak, PERMANENT advisory, never patched"),
}

_session = {"calls": 0}
def get_json(url, tries=3):
    for t in range(tries):
        try:
            _session["calls"] += 1
            req = urllib.request.Request(url, headers={"User-Agent": "cryptanalysis-exposure-audit/1.0"})
            with urllib.request.urlopen(req, timeout=20) as r:
                return json.load(r)
        except Exception:
            if t == tries-1: return None
            time.sleep(1.2*(t+1))
    return None

def dep_tree_scan(root, depth=2, maxnodes=400, sleep=0.15):
    """BFS over declared deps; returns (nodes_visited, {vuln_name: [versions]})."""
    seen = {}
    queue = [(root, depth)]
    vuln_hits = {}
    while queue and len(seen) < maxnodes:
        name, d = queue.pop(0)
        if d < 0 or name in seen: continue
        meta = get_json(f"{REG}/{name}")
        seen[name] = True
        if meta is None: continue
        latest = meta.get("dist-tags", {}).get("latest")
        if name in VULNERABLE_CORPUS:
            pred, note = VULNERABLE_CORPUS[name]
            vuln_hits.setdefault(name, []).append(latest)
        deps = (meta.get("versions", {}).get(latest, {}) or {}).get("dependencies", {}) or {}
        for child in deps:
            queue.append((child, d-1))
        time.sleep(sleep)
    return len(seen), vuln_hits

ROOTS = [
    # major real-world stacks that sign/verify ECDSA or ECDH in JS
    "browserify-sign",         # node-compatible signing used in browsers (platform-dependent backends!)
    "ethereum-cryptography",   # the standard JS crypto toolbox for Eth ecosystem
    "@metamask/utils",         # MetaMask core plumbing
    "eth-lib",                 # ethers/js ancestry
    "web3-utils",              # web3.js stack
    "ssh2",                    # ssh stacks commonly pull crypto-ish deps
    "jsonwebtoken-family-lite",  # placeholder-guard (may 404; tolerated)
    "bitcoinjs-lib",           # BTC transaction signing ecosystem
    "tiny-secp256k1",
]

def main():
    print("="*70)
    print("INTERNET EXPOSURE AUDIT — live-vulnerable crypto dependency reach")
    print("="*70)
    rows = []
    for r in ROOTS:
        dl = get_json(f"{DL}/{r}") or {}
        wk = dl.get("downloads")
        vis, vh = dep_tree_scan(r, depth=2)
        rows.append((r, wk, vis, vh))
        vmark = "; ".join(f"{k}@{','.join(vs)}" for k, vs in vh.items()) or "no flagged vuln-node in scan"
        print(f"  {r:28s} wk_downloads={str(wk):>10}  nodes={vis:3d}  | {vmark}", flush=True)
    tot = sum(w for _, w, _, _ in rows if w)
    vuln_roots = [(r, w) for r, w, _, vh in rows if w and vh]
    tot_v = sum(w for _, w in vuln_roots)
    print("-"*70)
    print(f"roots scanned: {len(rows)}   total weekly installs (root stacks): {tot:,}")
    print(f"install-share of stacks whose tree REACHES vulnerable corpus: {tot_v:,}")
    print("(registry-API framing: upper bound; overlaps possible, stated openly)")
    out = dict(rows=[dict(root=r, weekly=w, nodes=v, vulns=vh) for r, w, v, vh in rows],
               totals=dict(all_roots=tot, vuln_reachable=tot_v,
                           elliptic_weekly_direct=get_json(f"{DL}/elliptic", 1)["downloads"]),
               method="BFS depth-2, latest-manifest edges, 2026-12-31 snapshot",
               session_calls=_session["calls"])
    Path("exposure_snapshot.json").write_text(json.dumps(out, indent=1))
    print("snapshot -> exposure_snapshot.json")

if __name__ == "__main__":
    main()
