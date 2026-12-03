"""Find code references (rip-relative) to strings in a PE file and disassemble around them.
Usage: python xref.py <pe> <string> [<string> ...]"""
import re, struct, sys
import capstone, pefile

pe = pefile.PE(sys.argv[1], fast_load=True)
img = pe.get_memory_mapped_image()
base = pe.OPTIONAL_HEADER.ImageBase
text = [s for s in pe.sections if s.Characteristics & 0x20000000][0]
t0, t1 = text.VirtualAddress, text.VirtualAddress + text.Misc_VirtualSize
code = img[t0:t1]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
for s in sys.argv[2:]:
    for enc in ("ascii", "utf-16le"):
        for m in re.finditer(re.escape(s.encode(enc)), img):
            a = m.start()
            print("== %r (%s) at rva %#x" % (s, enc, a))
            for i in range(len(code) - 7):
                if code[i + 1] in (0x8d, 0x8b) and code[i] in (0x48, 0x4c) and (code[i + 2] & 0xC7) == 0x05:
                    disp = struct.unpack_from("<i", code, i + 3)[0]
                    if t0 + i + 7 + disp == a:
                        x = t0 + i
                        print("   xref at %#x" % x)
                        for ins in md.disasm(img[x - 0x30:x + 0x60], x - 0x30):
                            print("      %08x %s %s" % (ins.address, ins.mnemonic, ins.op_str))
