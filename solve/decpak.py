from cryptography.hazmat.primitives.ciphers.aead import AESGCM
key=bytes.fromhex("caf5af53f0a887e5efe9cd64ac5267bc98cbb3345df29a16c772efcfa67d2715")
pak=open('extracted/assets/flutter_assets/assets/data/outpost.pak','rb').read()
pt=AESGCM(key).decrypt(pak[:12], pak[12:], None)
open('outpost.json','wb').write(pt)
print("len",len(pt))
print(pt.decode('utf-8','replace'))
