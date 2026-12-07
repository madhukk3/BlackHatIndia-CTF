import json,hashlib
# ---- P256 ----
class Curve:
    def __init__(s,p,a,b,Gx,Gy,n): s.p,s.a,s.b,s.Gx,s.Gy,s.n=p,a,b,Gx,Gy,n
    def inv(s,x): return pow(x%s.p,s.p-2,s.p)
    def add(s,P,Q):
        if P is None:return Q
        if Q is None:return P
        x1,y1=P;x2,y2=Q
        if x1==x2 and (y1+y2)%s.p==0:return None
        m=((3*x1*x1+s.a)*s.inv(2*y1) if P==Q else (y2-y1)*s.inv(x2-x1))%s.p
        x3=(m*m-x1-x2)%s.p; return (x3,(m*(x1-x3)-y1)%s.p)
    def mul(s,k,P):
        R=None;k%=s.n
        while k:
            if k&1:R=s.add(R,P)
            P=s.add(P,P);k>>=1
        return R
    def G(s):return(s.Gx,s.Gy)
C=Curve(0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff,
 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc,
 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5,
 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551)
n=C.n
# ---- Dart Random ----
MASK64=(1<<64)-1
def wang(x):
    n=x&MASK64
    n=((~n)+(n<<21))&MASK64; n=(n^(n>>24))&MASK64; n=(n*265)&MASK64
    n=(n^(n>>14))&MASK64; n=(n*21)&MASK64; n=(n^(n>>28))&MASK64; n=(n+(n<<31))&MASK64
    return n if n else 0x5a17
class DR:
    def __init__(s,seed):
        s._state=wang(seed&MASK64)
        for _ in range(4):s._n()
    def _n(s):
        lo=s._state&0xffffffff;hi=(s._state>>32)&0xffffffff;s._state=(0xffffda61*lo)+hi
    def nextInt(s,m):
        while True:
            s._n();r=s._state&0xffffffff;res=r%m
            if (r-res+m)<=(1<<32):return res
def kbytes_be(seed):
    r=DR(seed);return int.from_bytes(bytes(r.nextInt(256) for _ in range(32)),'big')
# ---- recover ----
d=json.load(open('outpost.json'))
wb=bytes.fromhex(d['warden_pub']);Q=(int.from_bytes(wb[1:33],'big'),int.from_bytes(wb[33:65],'big'))
ds=set()
for rc in d['receipts']:
    seal=bytes.fromhex(rc['seal']);r=int.from_bytes(seal[:32],'big');s=int.from_bytes(seal[32:],'big')
    msg=json.dumps({k:v for k,v in rc.items() if k!='seal'},separators=(',',':')).encode()
    z=int.from_bytes(hashlib.sha256(msg).digest(),'big')
    k=kbytes_be(rc['serial']^rc['issued_at_ms'])%n
    ds.add(((s*k-z)*pow(r,-1,n))%n)
print("distinct recovered privs:",len(ds))
priv=ds.pop()
print("warden_priv =",hex(priv))
print("priv*G == warden_pub:",C.mul(priv,C.G())==Q)
open('warden_priv.txt','w').write(hex(priv))
