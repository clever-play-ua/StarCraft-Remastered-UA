"""Disassemble a function from the memory snapshot. Usage: python dis.py <snapshot exe> <rva hex> [max insns]
Stops at the function end from .pdata if found. Annotates rip-relative string refs."""
import struct, sys, pefile, capstone

exe, rva, maxn = sys.argv[1], int(sys.argv[2], 16), int(sys.argv[3]) if len(sys.argv) > 3 else 400
pe = pefile.PE(exe, fast_load=True)
img = pe.get_memory_mapped_image()
end = None
pd = [s for s in pe.sections if s.Name.startswith(b".pdata")][0]
for i in range(0, pd.Misc_VirtualSize, 12):
    b, e, _ = struct.unpack_from("<III", img, pd.VirtualAddress + i)
    if b == rva:
        end = e
        break
IMP = {}
try:
    dp = pefile.PE(r"F:/Games/StarCraft/x86_64/StarCraft.exe", fast_load=True)
    dp.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    for d in dp.DIRECTORY_ENTRY_IMPORT:
        for i in d.imports:
            IMP[i.address - dp.OPTIONAL_HEADER.ImageBase] = "%s!%s" % (d.dll.decode(), (i.name or b"#%d" % i.ordinal).decode())
except Exception as ex:
    print("imports:", ex)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = False
start = int(sys.argv[4], 16) if len(sys.argv) > 4 else rva
code = img[start:(end or rva + 0x2000)]
n = 0


def strat(a):
    if 0 < a < len(img):
        s = img[a:a + 80]
        z = s.find(b"\0")
        t = s[:z if z >= 0 else 80]
        if len(t) >= 3 and all(32 <= c < 127 for c in t):
            return repr(t.decode())
        w = img[a:a + 120]
        try:
            u = w.decode("utf-16le").split("\0")[0]
            if len(u) >= 3 and all(32 <= ord(c) < 127 for c in u):
                return "L" + repr(u)
        except UnicodeDecodeError:
            pass
    return ""


for ins in md.disasm(code, start):
    note = ""
    if "rip" in ins.op_str and "[" in ins.op_str:
        try:
            disp = ins.op_str.split("rip")[1].split("]")[0].replace(" ", "")
            tgt = ins.address + ins.size + int(disp, 16) if disp else ins.address + ins.size
            note = "  ; -> %#x %s" % (tgt, IMP.get(tgt) or strat(tgt))
        except ValueError:
            pass
    print("%08x  %-7s %s%s" % (ins.address, ins.mnemonic, ins.op_str, note))
    n += 1
    if n >= maxn:
        break
print("end", hex(end) if end else None)
