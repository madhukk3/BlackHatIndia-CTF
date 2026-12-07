import json,hashlib,hmac
exec(open('recover.py').read().split('# ---- recover ----')[0])  # Curve C, DR, helpers
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

priv=int(open('warden_priv.txt').read(),16)
d=json.load(open('outpost.json'))
salt=bytes.fromhex("b9a4aecd7b810d2902bc5951f117c6e7df8c47f15c7a9f0757fae76f411739a6")
eph=bytes.fromhex(d['cache']['eph']); E=(int.from_bytes(eph[1:33],'big'),int.from_bytes(eph[33:65],'big'))
iv=bytes.fromhex(d['cache']['iv']); ct=bytes.fromhex(d['cache']['ct'])
S=C.mul(priv,E)
x=S[0].to_bytes(32,'big'); y=S[1].to_bytes(32,'big')
print("shared x:",x.hex())

secrets={'x':x,'x||y':x+y,'04||x||y':b'\x04'+x+y,'comp':bytes([2+(S[1]&1)])+x}
labels=[b"waystation/cache/v4",b"",b"waystation/cache/v4\x00",None]

def hkdf(ikm,info):
    return HKDF(algorithm=SHA256(),length=32,salt=salt,info=info).derive(ikm)

def trygcm(key,aad):
    try:
        pt=AESGCM(key).decrypt(iv,ct,aad)
        return pt
    except Exception: return None

aads=[None,b"waystation/cache/v4",eph,bytes.fromhex(d['cache']['eph'])]
found=False
for sn,sec in secrets.items():
    keyset={}
    for lb in labels:
        if lb is not None:
            keyset[f'hkdf info={lb!r}']=hkdf(sec,lb)
    keyset['sha256(sec)']=hashlib.sha256(sec).digest()
    keyset['sha256(salt||sec)']=hashlib.sha256(salt+sec).digest()
    keyset['sha256(sec||salt)']=hashlib.sha256(sec+salt).digest()
    for it in (1000,10000,100000,1,2048,4096):
        keyset[f'pbkdf2-{it}']=PBKDF2HMAC(algorithm=SHA256(),length=32,salt=salt,iterations=it).derive(sec)
    for kn,key in keyset.items():
        for aad in aads:
            pt=trygcm(key,aad)
            if pt is not None:
                print(f"\n*** DECRYPTED *** secret={sn} kdf={kn} aad={aad!r}")
                print("len",len(pt))
                print(pt.decode('utf-8','replace'))
                found=True
if not found: print("no combo worked")
