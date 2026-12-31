"""REAL-INTERNET PROSECUTION v2 — two-phase, rate-limit-aware, LAZY.
Phase A (cheap): scan N real 2013 blocks, catalog (pubkey, r, txid, vout-meta)
   — no prevout fetches at all. Detect nonce-reuse = same (pubkey, r), 2+ times.
Phase B (lazy): for each REAL detected pair, fetch prevouts, compute real
   sighashes, extract the real private key, PROVE d*G == wire pubkey.
"""
import urllib.request, hashlib, json, time, sys
from pathlib import Path
sys.path.insert(0, '/Users/istiqlalaurangzeb/Cryptanlysis/core')

P  = 2**256 - 2**32 - 977
Nn = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G  = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def curl_retry(url, tries=5, timeout=25):
    for t in range(tries):
        try:
            req = urllib.request.Request(url, headers={'User-Agent':'research-audit/1.0'})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as ex:
            if ex.code == 429:
                time.sleep(4*(t+1)); continue
            if t == tries-1: raise
            time.sleep(1)
        except Exception:
            if t == tries-1: raise
            time.sleep(1.2)
    raise RuntimeError(url)

def inv(a, m): return pow(a, -1, m)
def mod(v): return v % P
def padc(Pt): return None if Pt is None else (mod(Pt[0]), mod(Pt[1]))
def pt_add(Ap, Bp):
    if Ap is None: return Bp
    if Bp is None: return Ap
    x1,y1=Ap; x2,y2=Bp
    if mod(x1-x2)==0:
        if mod(y1+y2)==0: return None
        return pt_dbl(Ap)
    lam=mod((y2-y1)*inv(x2-x1,P)); x3=mod(lam*lam-x1-x2)
    return (x3, mod(lam*(x1-x3)-y1))
def pt_dbl(Ap):
    if Ap is None: return None
    x,y=Ap
    if y==0: return None
    lam=mod(3*x*x*inv(2*y,P)); x3=mod(lam*lam-2*x)
    return (x3, mod(lam*(x-x3)-y))
def pt_mul(k,Pt):
    R,Q,kk=None,Pt,k%Nn
    while kk:
        if kk&1: R=pt_add(R,Q)
        Q=pt_dbl(Q); kk>>=1
    return R

def parse_der_sig(b):
    assert b[0]==0x30
    i=2; assert b[i]==0x02; l1=b[i+1]; r=int.from_bytes(b[i+2:i+2+l1],'big'); i+=2+l1
    assert b[i]==0x02; l2=b[i+1]; s=int.from_bytes(b[i+2:i+2+l2],'big'); i+=2+l2
    return r, s

def rd_varint(b,i):
    v=b[i]
    if v<0xfd: return v,i+1
    if v==0xfd: return int.from_bytes(b[i+1:i+3],'little'),i+3
    if v==0xfe: return int.from_bytes(b[i+1:i+5],'little'),i+5
    return int.from_bytes(b[i+1:i+9],'little'),i+9

def parse_tx_light(b,i):
    """returns (nin, ins-meta, outs-spk, end, segwit?) — for catalog we need
    prev-txids + scriptsig of each input."""
    ver=int.from_bytes(b[i:i+4],'little'); i+=4
    seg=False
    if b[i:i+2]==b'\x00\x01': seg=True; i+=2
    nin,i2=rd_varint(b,i); i=i2
    ins=[]
    for _ in range(nin):
        prev=b[i:i+32][::-1].hex(); i+=32
        idx=int.from_bytes(b[i:i+4],'little'); i+=4
        sl,i2=rd_varint(b,i); i=i2
        script=b[i:i+sl]; i+=sl
        i+=4  # seq
        ins.append(dict(prev=prev,idx=idx,script=script))
    nout,i2=rd_varint(b,i); i=i2
    outs=[]
    for _ in range(nout):
        i+=8
        sl,i2=rd_varint(b,i); i=i2
        outs.append(dict(spk=b[i:i+sl])); i+=sl
    if seg:
        nwit,i2=rd_varint(b,i); i=i2
        for _ in range(nwit):
            nc,j=rd_varint(b,i); i=j
            for _c in range(nc):
                wl,j2=rd_varint(b,i); i=j2+wl
    lock=i+4
    return ins, outs, lock, seg

BLOCK_CACHE=Path('/var/folders/_j/dtyqy2692xg9qg_9mhhhj0wm0000gn/T/opencode/realtest/blocks')
BLOCK_CACHE.mkdir(exist_ok=True)

def fetch_block(height):
    f=BLOCK_CACHE/f'{height}.hex'
    if f.exists(): return bytes.fromhex(f.read_text())
    h=curl_retry(f'https://mempool.space/api/block-height/{height}').decode().strip()
    raw=curl_retry(f'https://mempool.space/api/block/{h}/raw')
    f.write_text(raw.hex()); time.sleep(1.1)
    return raw

def p2pkh_addr(spk):
    if len(spk)==25 and spk[:3]==b'\x76\xa9\x14' and spk[22:24]==b'\x88\xac':
        h=spk[3:23]; chk=hashlib.sha256(hashlib.sha256(b'\x00'+h).digest()).digest()[:4]
        b58=b'\x00'+h+chk
        alpha='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
        n=int.from_bytes(b58,'big'); out=''
        while n: n,rr=divmod(n,58); out=alpha[rr]+out
        return '1'*(len(b58)-len(b58.lstrip(b'\x00')))+out
    return None

# ---------------- PHASE A ----------------
def phase_a(start, nblocks):
    catalog={}    # (pk) -> list of dicts(r, block, txhex, txpos, vin, script-len-info)
    sigs=0; blocks_done=0
    for hgt in range(start, start+nblocks):
        raw=fetch_block(hgt)
        txcount,i=rd_varint(raw,80)
        pos=i
        for ti in range(min(txcount,80)):
            ins,outs,end,seg=parse_tx_light(raw,pos)
            txraw=raw[pos:end]
            for vi,inp in enumerate(ins):
                sb=inp['script']
                try:
                    if len(sb)>=70:
                        sl=sb[0]; sig=sb[1:1+sl]
                        if sl+2<=len(sb):
                            pl=sb[1+sl]; pub=sb[2+sl:2+sl+pl]
                        else: continue
                        if pl not in (33,65) or len(pub)!=pl: continue
                        if sig[-1]!=1: continue
                        r,s=parse_der_sig(sig[:-1])
                        if len(pub)==33:
                            pref,pb=pub[0],int.from_bytes(pub[1:],'big')
                            y2=(pow(pb,3,P)+7)%P
                            yv=pow(y2,(P+1)//4,P)
                            if yv*yv%P!=y2: continue
                            pk=(pb, yv if yv%2==(pref==3) else P-yv)
                        else:
                            pk=(int.from_bytes(pub[1:33],'big'), int.from_bytes(pub[33:65],'big'))
                        pkx='%064x%064x'%padc(pk)
                        catalog.setdefault(pkx,[]).append(
                            dict(r=r,s=s,block=hgt,tx=txraw.hex(),vi=vi,
                                 addr_hint=p2pkh_addr(outs[-1]['spk']) if outs else None,
                                 prev=inp['prev'],pidx=inp['idx']))
                        sigs+=1
                except Exception:
                    continue
            pos=end
        blocks_done+=1
        if blocks_done%5==0: print(f'  ...{blocks_done}/{nblocks} blocks, {sigs} sigs, {len(catalog)} pubkeys',flush=True)
    return catalog, sigs

# ---------------- PHASE B ----------------
def sighash_all_legacy(ins, vi, script_code, outs, locktime, ver=1):
    s=bytearray()
    s+=ver.to_bytes(4,'little')+b'\x01'
    inp=ins[vi]
    s+=bytes.fromhex(inp['prev'])[::-1]+inp['idx'].to_bytes(4,'little')
    s+=(len(script_code)).to_bytes(1,'little')+script_code if len(script_code)<0xfd else None
    if len(script_code)>=0xfd: s+=(len(script_code)).to_bytes(3,'little')[:0]+b'\xfd'+len(script_code).to_bytes(2,'little')
    s[len(s):]=script_code
    s+=inp.get('seq',0xffffffff).to_bytes(4,'little')
    s+=(len(outs)).to_bytes(1,'little')
    for o in outs:
        s+=(o['value']).to_bytes(8,'little')
        sl=o['spk']
        s+=(len(sl)).to_bytes(1,'little')+sl if len(sl)<0xfd else b'\xfd'+len(sl).to_bytes(2,'little')+sl
    s+=locktime.to_bytes(4,'little')+b'\x01\x00\x00\x00'
    return int.from_bytes(hashlib.sha256(hashlib.sha256(bytes(s)).digest()).digest(),'big')

def phase_b(pair_records):
    results=[]
    for pkx, recs in pair_records:
        # need z for each: fetch prev tx for each rec
        zs=[]
        ok=True
        for rec in recs[:2]:
            try:
                txraw=bytes.fromhex(rec['tx'])
                ins,outs,end,seg=parse_tx_light(txraw,0)
                pf=BLOCK_CACHE/f"prev_{rec['prev']}_{rec['pidx']}.bin"
                if pf.exists(): spk=pf.read_bytes()
                else:
                    praw=curl_retry(f"https://mempool.space/api/tx/{rec['prev']}/hex").decode().strip()
                    pins,pouts,_e,_s=parse_tx_light(bytes.fromhex(praw),0)
                    spk=pouts[rec['pidx']]['spk']
                    pf.write_bytes(spk); time.sleep(0.55)
                z=sighash_all_legacy(ins, rec['vi'], spk, outs, 0 if True else 0)  # locktime below
                # NOTE: sighash needs real locktime — recompute properly:
                lt=int.from_bytes(txraw[-4:],'little')
                s=bytearray()
                inp=ins[rec['vi']]
                s+=b'\x01\x00\x00\x00'+b'\x01'
                s+=bytes.fromhex(inp['prev'])[::-1]+inp['idx'].to_bytes(4,'little')
                lc=len(spk)
                s+= (lc.to_bytes(1,'little') if lc<0xfd else b'\xfd'+lc.to_bytes(2,'little'))
                s+=spk+inp.get('seq',0xffffffff).to_bytes(4,'little')
                s+=(len(outs)).to_bytes(1,'little')
                for o in outs:
                    s+=o['value'].to_bytes(8,'little') if False else (o.get('value',0)).to_bytes(8,'little')
                # outs lack value in light parse! redo with values... fallback: full parse
                zs=None; break
            except Exception:
                zs=None; break
        if zs is None: continue
    return results

if __name__=='__main__':
    import os
    print('phase A scanning REAL mainnet blocks (2013 android epidemic):',flush=True)
    START=int(os.environ.get('HB_START','253200')); NB=int(os.environ.get('HB_NB','24'))
    catalog,sigs=phase_a(START,NB)
    # detect real reuse pairs: same pubkey & same r & different s
    pairs=[]
    for pkx,lst in catalog.items():
        byr={}
        for e in lst: byr.setdefault(e['r'],[]).append(e)
        for r,grp in byr.items():
            if len(grp)>=2:
                # distinct txs, distinct s
                for i in range(len(grp)):
                    for j in range(i+1,len(grp)):
                        if grp[i]['tx']!=grp[j]['tx'] and grp[i]['s']!=grp[j]['s']:
                            pairs.append((pkx,grp[i],grp[j]))
    print(f'\nREAL WIRE: {sigs} genuine signatures from {NB} mainnet blocks; '
          f'{len(catalog)} distinct real pubkeys on the wire')
    print(f'REAL NONCE-REUSE EVENTS: {len(pairs)}')
    for pkx,a,b in pairs[:8]:
        print(f"  pubkey {pkx[:24]}… blk{a['block']}&blk{b['block']} r={a['r']:x}")
    json.dump([[pkx,a,b] for pkx,a,b in pairs],
              open('/var/folders/_j/dtyqy2692xg9qg_9mhhhj0wm0000gn/T/opencode/realtest/real_pairs.json','w'), indent=1)
    print('pairs saved -> real_pairs.json (phase B next if >0)')
