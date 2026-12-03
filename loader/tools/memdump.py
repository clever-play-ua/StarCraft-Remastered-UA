"""Read-only snapshot of the running StarCraft.exe (x64) image for static analysis.

The .text section is encrypted on disk and decrypted in memory at start. This opens the process with
PROCESS_VM_READ only, copies the code/read-only sections out of memory into a copy of the disk PE and sets
ImageBase to the runtime base (so absolute pointers already relocated by the loader stay consistent).
Usage: python memdump.py <disk exe> <out exe>
"""
import ctypes, ctypes.wintypes as W, struct, subprocess, sys

exe, out = sys.argv[1], sys.argv[2]
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
k32.OpenProcess.restype = W.HANDLE
k32.ReadProcessMemory.argtypes = [W.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                  ctypes.POINTER(ctypes.c_size_t)]

pids = [int(l.split('","')[1]) for l in subprocess.run(
    ["tasklist", "/fi", "imagename eq StarCraft.exe", "/fo", "csv", "/nh"],
    capture_output=True, text=True).stdout.splitlines() if l.startswith('"StarCraft.exe"')]
if len(pids) != 1:
    raise SystemExit("StarCraft.exe processes found: %s" % pids)
PROCESS_QUERY_INFORMATION, PROCESS_VM_READ = 0x400, 0x10
h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pids[0])
if not h:
    raise SystemExit("OpenProcess failed: %d" % ctypes.get_last_error())
mods = (W.HMODULE * 1024)()
need = W.DWORD()
if not psapi.EnumProcessModulesEx(h, mods, ctypes.sizeof(mods), ctypes.byref(need), 3):
    raise SystemExit("EnumProcessModulesEx failed: %d" % ctypes.get_last_error())
base = None
name = ctypes.create_unicode_buffer(520)
for m in mods[:need.value // ctypes.sizeof(W.HMODULE)]:
    psapi.GetModuleFileNameExW(h, W.HMODULE(m), name, 520)
    if name.value.lower().endswith("\\starcraft.exe"):
        base = m
        break
print("pid %d, module %s, base %#x" % (pids[0], name.value, base))


def read(addr, size):
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t()
    if not k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, size, ctypes.byref(got)):
        raise SystemExit("ReadProcessMemory %#x+%#x failed: %d" % (addr, size, ctypes.get_last_error()))
    return buf.raw[:got.value]


pe = bytearray(open(exe, "rb").read())
e = struct.unpack_from("<I", pe, 0x3C)[0]
nsec = struct.unpack_from("<H", pe, e + 6)[0]
opt = e + 24
struct.pack_into("<Q", pe, opt + 24, base)                    # ImageBase = runtime base
sec = opt + struct.unpack_from("<H", pe, e + 20)[0]
for i in range(nsec):
    s = sec + 40 * i
    nm = pe[s:s + 8].rstrip(b"\0").decode()
    vsize, va, rsize, rptr = struct.unpack_from("<IIII", pe, s + 8)
    if nm in (".text", ".rdata", ".pdata", ".rodata", "_RDATA"):
        n = min(vsize, rsize)
        pe[rptr:rptr + n] = read(base + va, n)
        print("%-8s %#x bytes from memory" % (nm, n))
open(out, "wb").write(pe)
print("written", out)
