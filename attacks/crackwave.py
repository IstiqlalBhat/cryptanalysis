"""OPERATION CRACKWAVE — massive real-mainnet weak-nonce hunt.
Two lanes, chunked/resumable, on-disk accumulation:
  E: 2013 epidemic (blocks 233,000..251,500, stride-sampled) — legacy P2PKH/P2PK
  T: TODAY (last ~60 blocks) — SegWit witness parsing (P2WPKH ECDSA sigs)
Detection: same-wire-pubkey duplicate-r across distinct signatures (real nonce reuse).
Everything from real chain data via public APIs; catalog persisted per chunk.
"""
import urllib.request, urllib.error, hashlib, json, time, sys, os
from pathlib import Path

BASE = Path('/var/folders/_j/dtyqy2692xg9qg_9mhhhj0wm0000gn/T/opencode/realtest/crackwave')
BASE.mkdir(parents=True, exist_ok=True)
CATALOG = BASE / 'catalog.json'
PAIRS   = BASE / 'pairs.json'

P  = 2**256 - 2**32 - 977
Nn = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

def curl_retry(url, tries=6, timeout=30):
    for t in range(tries):
        try:
            req=urllib.request.Request(url, headers={'User-Agent':'research-audit/2.0'})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as ex:
            if ex.code==429: time.sleep(5*(t+1)); continue
            raise
        except Exception:
            if t==tries-1: raise
            time.sleep(2)
    raise RuntimeError(url)

def rd_varint(b,i):
    v=b[i]
    if v<0xfd: return v,i+1
    if v==0xfd: return int.from_bytes(b[i+1:i+3],'little'),i+3
    if v==0xfe: return int.from_bytes(b[i+1:i+5],'little'),i+5
    return int.from_bytes(b[i+1:i+9],'little'),i+9

def parse_tx_full(b,i):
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
        seq=int.from_bytes(b[i:i+4],'little'); i+=4
        ins.append(dict(prev=prev,idx=idx,script=script,seq=seq))
    nout,i2=rd_varint(b,i); i=i2
    outs=[]
    for _ in range(nout):
        val=int.from_bytes(b[i:i+8],'little'); i+=8
        sl,i2=rd_varint(b,i); i=i2
        outs.append(dict(value=val,spk=b[i:i+sl])); i+=sl
    witnesses=[]
    if seg:
        nwit,i2=rd_varint(b,i); i=i2
        for _ in range(nwit):
            nc,j=rd_varint(b,i); i=j
            items=[]
            for _c in range(nc):
                wl,j2=rd_varint(b,i); i=j2
                items.append(b[i:i+wl]); i+=wl
            witnesses.append(items)
    lock=int.from_bytes(b[i:i+4],'little'); i+=4
    return dict(ins=ins,outs=outs,witnesses=witnesses,seg=seg,lock=lock,end=i)

def parse_der(b):
    if not b or b[0]!=0x30: raise ValueError
    i=2
    if b[i]!=0x02: raise ValueError
    l1=b[i+1]
    if l1==0 or l1>33: raise ValueError
    r=int.from_bytes(b[i+2:i+2+l1],'big'); i=i+2+l1
    if i>=len(b) or b[i]!=0x02: raise ValueError
    l2=b[i+1]
    if l2==0 or l2>33: raise ValueError
    s=int.from_bytes(b[i+2:i+2+l2],'big')
    if i+2+l2 != len(b): raise ValueError
    return r,s

def wire_pubkey(sb):
    """legacy scriptsig: [sig][pubkey] — returns (r,s) or None and pubkey bytes"""
    try:
        sl=sb[0]
        if sl<9 or sl>74: return None
        sig=sb[1:1+sl]
        if 2+sl>len(sb): return None
        pl=sb[1+sl]
        if pl not in (33,65) or 2+sl+pl>len(sb): return None
        pub=sb[2+sl:2+sl+pl]
        r,s=parse_der(sig[:-1])
        if sig[-1]!=1: return None
        return r,s,pub
    except Exception:
        return None

def witness_pubkey(wit):
    try:
        if len(wit)>=2:
            sig=wit[0]; pub=wit[1]
            if len(pub)==33 and pub[0] in (2,3):
                r,s=parse_der(sig[:-1])
                if sig[-1]!=1: return None
                return r,s,pub
    except Exception:
        return None
    return None

def pub_to_xy(pub):
    if len(pub)==33:
        pref,pbx=pub[0],int.from_bytes(pub[1:],'big')
        y2=(pow(pbx,3,P)+7)%P
        yv=pow(y2,(P+1)//4,P)
        if yv*yv%P!=y2: return None
        return (pbx, yv if yv%2==(pref==3) else P-yv)
    if len(pub)==65 and pub[0]==4:
        return (int.from_bytes(pub[1:33],'big'), int.from_bytes(pub[33:65],'big'))
    return None

def fetch_block(height):
    f=BASE/f'{height}.hex'
    if f.exists(): return bytes.fromhex(f.read_text())
    h=curl_retry(f'https://mempool.space/api/block-height/{height}').decode().strip()
    raw=curl_retry(f'https://mempool.space/api/block/{h}/raw')
    f.write_text(raw.hex()); time.sleep(1.0)
    return raw

def scan_blocks(heights):
    cat = json.loads(CATALOG.read_text()) if CATALOG.exists() else {}
    sigcount = sum(len(v) for v in cat.values())
    for hgt in heights:
        try:
            raw=fetch_block(hgt)
        except Exception as ex:
            print(f'  block {hgt}: fetch fail ({ex}) — skip', flush=True)
            continue
        txcount,i=rd_varint(raw,80)
        pos=i
        for ti in range(min(txcount,200)):
            try:
                tx=parse_tx_full(raw,pos)
            except Exception:
                break
            for vi,inp in enumerate(tx['ins']):
                wp=wire_pubkey(inp['script'])
                if wp: r,s,pub=wp; vx='legacy'
                elif tx['seg'] and vi<len(tx['witnesses']):
                    wp=witness_pubkey(tx['witnesses'][vi]); vx='witness'
                    if not wp: continue
                    r,s,pub=wp
                else: continue
                xy=pub_to_xy(pub)
                if xy is None: continue
                pkx='%064x%064x'%xy
                cat.setdefault(pkx,[]).append(dict(r=format(r,'x'),s=format(s,'x'),
                    block=hgt, tx=pos, vi=vi, tx_len=tx['end']-pos, via=vx))
                sigcount+=1
            pos=tx['end']
        if (hgt)%10==0:
            CATALOG.write_text(json.dumps(cat))
            print(f'  blk {hgt}: cum sigs={sigcount} pubkeys={len(cat)}', flush=True)
    CATALOG.write_text(json.dumps(cat))
    return sigcount, len(cat)

def find_pairs():
    cat=json.loads(CATALOG.read_text())
    pairs=[]
    for pkx,lst in cat.items():
        byr={}
        for e in lst: byr.setdefault(e['r'],[]).append(e)
        for r,grp in byr.items():
            if len(grp)<2: continue
            for i in range(len(grp)):
                for j in range(i+1,len(grp)):
                    a,b=grp[i],grp[j]
                    if a['s']!=b['s']:
                        pairs.append(dict(pk=pkx,a=a,b=b))
    PAIRS.write_text(json.dumps(pairs,indent=1))
    return pairs

if __name__=='__main__':
    import argparse
    ap=argparse.ArgumentParser()
    ap.add_argument('--lane',choices=['E','T'],required=True)
    ap.add_argument('--chunk',type=int,default=60)
    ap.add_argument('--stride',type=int,default=74)
    a=ap.parse_args()
    if a.lane=='E':
        import os as _os
        lo_env=_os.environ.get('CW_LO'); hi_env=_os.environ.get('CW_HI')
        LO,HI=(int(lo_env),int(hi_env)) if lo_env else (233000,251500)
        todo=[h for h in range(LO,HI,a.stride)]
        done=set(e['block'] for lst in (json.loads(CATALOG.read_text()).values() if CATALOG.exists() else []) for e in lst)
        todo=[h for h in todo if h not in done]
        batch=todo[:a.chunk]
        print(f'LANE E epidemic: {len(todo)} candidate blocks queued; scanning {len(batch)}: {batch[:4]}…{batch[-1:]}',flush=True)
        sc,pk=scan_blocks(batch)
    else:
        tip=int(curl_retry('https://mempool.space/api/blocks/tip/height').decode())
        todo=list(range(tip-59,tip+1))
        done=set(e['block'] for lst in (json.loads(CATALOG.read_text()).values() if CATALOG.exists() else []) for e in lst)
        todo=[h for h in todo if h not in done]
        batch=todo[:a.chunk]
        print(f'LANE T today: scanning {len(batch)} latest blocks: {batch[:3]}…{batch[-1:]}',flush=True)
        sc,pk=scan_blocks(batch)
    pairs=find_pairs()
    print(f'\nSTATE: {sc} real signatures | {pk} pubkeys | {len(pairs)} REAL duplicate-nonce pairs',flush=True)
    for pr in pairs[:10]:
        print(f"  pk {pr['pk'][:20]}… blk{pr['a']['block']}/blk{pr['b']['block']} ({pr['a']['via']})")
