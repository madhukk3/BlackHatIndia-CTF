import json,hashlib
exec(open('ecc.py').read().split('d=json.load')[0])
C=P256; n=C.n
MASK64=(1<<64)-1
def wang(x):
    n=x&MASK64
    n=((~n)+(n<<21))&MASK64
    n=(n^(n>>24))&MASK64
    n=(n*265)&MASK64
    n=(n^(n>>14))&MASK64
    n=(n*21)&MASK64
    n=(n^(n>>28))&MASK64
    n=(n+(n<<31))&MASK64
    if n==0:n=0x5a17
    return n
class DR:
    def __init__(s,seed):
        s._state=wang(seed&MASK64)
        for _ in range(4):s._n()
    def _n(s):
        lo=s._state&0xffffffff; hi=(s._state>>32)&0xffffffff
        s._state=(0xffffda61*lo)+hi
    def nextInt(s,m):
        if (m&-m)==m:
            s._n(); return s._state&0xffffffff&(m-1)
        while True:
            s._n(); r=s._state&0xffffffff; res=r%m
            if (r-res+m)<=(1<<32): return res

d=json.load(open('outpost.json'))
recs=[]
for rc in d['receipts']:
    seal=bytes.fromhex(rc['seal'])
    recs.append((rc['serial'],rc['issued_at_ms'],int.from_bytes(seal[:32],'big')))

def kbytes_be(seed):
    r=DR(seed); return int.from_bytes(bytes(r.nextInt(256) for _ in range(32)),'big')
def kbytes_le(seed):
    r=DR(seed); return int.from_bytes(bytes(r.nextInt(256) for _ in range(32)),'little')
def k_8x32_be(seed):
    r=DR(seed); v=0
    for _ in range(8): v=(v<<32)|r.nextInt(1<<32)
    return v
def k_8x32_le(seed):
    r=DR(seed); v=0
    for i in range(8): v|=r.nextInt(1<<32)<<(32*i)
    return v
def k_double(seed):
    r=DR(seed); return int(r.nextInt(1<<26))  # placeholder

seedfns={'serial':lambda s,iss:s,'issued':lambda s,iss:iss,'serial^issued':lambda s,iss:s^iss}
kfns={'bytes_be':kbytes_be,'bytes_le':kbytes_le,'8x32_be':k_8x32_be,'8x32_le':k_8x32_le}
for sn,sf in seedfns.items():
    for kn,kf in kfns.items():
        ok=0
        for serial,iss,r in recs:
            seed=sf(serial,iss)
            k=kf(seed)%n
            if k==0: continue
            R=C.mul(k,C.G())
            if R and R[0]%n==r: ok+=1
        if ok: print(f"MATCH seed={sn} k={kn}: {ok}/{len(recs)}")
print("done")
