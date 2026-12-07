TBL_4a8=bytes.fromhex("258e18acd6113e79bb78aefe7715f72072fcde7a0115c09779f0055266f4e1f2")
TBL_4c8=bytes.fromhex("8a18f786a2f2cb86aef84a762d277a2d49149945ad4e3b767397453c51b754ac")
VAULT_DATA=bytes.fromhex("1c060a0c0b1913040f161a07090d001d1f18171b14121508101e1105010e0302")
PAK_XOR=bytes.fromhex("23085a9c0467a29c0b520d47a4921e11389b012b990c557b5045b62c82f47635")
PAK_DATA=bytes.fromhex("1118051401151a1c1612000e021d031b0c1f1e090a080719100f0617130b0d04")
VAULT_XOR=bytes.fromhex("06d6611890494cc1d1182b6dbd95276f8df25c051b008234ef7d925dbaa4eaff")

def gen(DATA,XOR,SBOX):
    out=bytearray(32)
    w9=0x0b
    for i in range(32):
        w14=(i*0xcd)>>10            # lsr #10 of i*0xcd
        w15=SBOX[DATA[i]]           # sbox lookup
        w15=(XOR[i]^w15)&0xff       # eor
        w14=(w14+(w14<<2))&0xffffffff  # *5
        w14=(i - w14)&0xff          # sub, &0xff  == i%5
        sh_l=(w14+1)&31
        sh_r=(w14^7)&31
        w16=(w15<<sh_l)&0xffffffff
        w14b=(w15>>sh_r)&0xffffffff
        w15m=w16&0xfe
        w14c=(w15m|w14b)&0xffffffff
        out[i]=(w9+w14c)&0xff
        w9=(w9+0x25)&0xffffffff
    return bytes(out)

pak=gen(PAK_DATA,PAK_XOR,TBL_4a8)
salt=gen(VAULT_DATA,VAULT_XOR,TBL_4c8)
print("ws_pak_key   hex:",pak.hex())
print("ws_pak_key   asc:",repr(pak))
print("ws_vault_salt hex:",salt.hex())
print("ws_vault_salt asc:",repr(salt))
