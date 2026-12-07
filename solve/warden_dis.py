from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_AARCH64
f=open('extracted/lib/arm64-v8a/libwarden.so','rb')
e=ELFFile(f)
# gather sections
for s in e.iter_sections():
    if s.name in ('.text','.rodata','.data','.data.rel.ro'):
        print(f"SECTION {s.name} addr={hex(s['sh_addr'])} size={hex(s['sh_size'])} off={hex(s['sh_offset'])}")
md=Cs(CS_ARCH_AARCH64, 0)
md.detail=True
text=e.get_section_by_name('.text')
tdata=text.data(); taddr=text['sh_addr']
def dis(name, start, end):
    print(f"\n==== {name} @ {hex(start)} ====")
    off=start-taddr
    for ins in md.disasm(tdata[off:end-taddr], start):
        print(f"{ins.address:#06x}: {ins.mnemonic}\t{ins.op_str}")
dis('ws_pak_key',0x6d8,0x758)
dis('ws_vault_salt',0x758,0x7e0)
