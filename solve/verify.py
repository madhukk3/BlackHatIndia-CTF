import json,hashlib,itertools
exec(open('ecc.py').read().split('d=json.load')[0])  # load curves + Curve
C=P256
d=json.load(open('outpost.json'))
wb=bytes.fromhex(d['warden_pub']); Q=(int.from_bytes(wb[1:33],'big'),int.from_bytes(wb[33:65],'big'))

def verify(z,r,s):
    if not(0<r<C.n and 0<s<C.n): return False
    w=pow(s,-1,C.n); u1=z*w%C.n; u2=r*w%C.n
    R=C.add(C.mul(u1,C.G()),C.mul(u2,Q))
    if R is None: return False
    return R[0]%C.n==r

rc=d['receipts'][0]
seal=bytes.fromhex(rc['seal']); r=int.from_bytes(seal[:32],'big'); s=int.from_bytes(seal[32:],'big')
serial=rc['serial']; issued=rc['issued_at_ms']

cands={}
cands['serial_str']=str(serial).encode()
cands['serial_be4']=serial.to_bytes(4,'big')
cands['serial_le4']=serial.to_bytes(4,'little')
cands['serial_be8']=serial.to_bytes(8,'big')
cands['id']=rc['id'].encode()
cands['id_serial']=f"{rc['id']}:{serial}".encode()
for sep in ['|',':',',','']:
    cands['join_'+sep]=sep.join([rc['id'],rc['parcel'],rc['from'],rc['to'],str(issued),str(serial)]).encode()
    cands['join2_'+sep]=sep.join([rc['id'],rc['parcel'],str(issued),str(serial)]).encode()
cands['parcel_serial']=f"{rc['parcel']}|{serial}".encode()
cands['issued_serial']=f"{issued}|{serial}".encode()
import json as J
cands['json_compact']=J.dumps(rc,separators=(',',':')).encode()
# with/without seal field
rc2={k:v for k,v in rc.items() if k!='seal'}
cands['json_noseal']=J.dumps(rc2,separators=(',',':')).encode()

for hn in ['sha256','sha1','sha512','sha384']:
    for name,msg in cands.items():
        h=hashlib.new(hn,msg).digest()
        # z = leftmost n bits (P256 n is 256 bits -> full 32 bytes; for sha1/sha512 truncate)
        if hn=='sha1':
            z=int.from_bytes(h,'big')
        else:
            z=int.from_bytes(h[:32],'big')
        if verify(z,r,s):
            print("MATCH",hn,name,repr(msg)[:80])
