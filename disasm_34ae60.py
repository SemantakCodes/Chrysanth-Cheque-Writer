from capstone import *
import struct

SRC = r"D:\maal\Cheque Writer\CSCheckWriter.exe"
data = open(SRC, "rb").read()

# Section map for VA -> file offset
sections = [
    {"name": ".text",  "ptr": 0x00000400, "vs": 0x00001000, "vsz": 0x004AE9FC, "rawsz": 0x004AEA00},
    {"name": ".itext", "ptr": 0x004AEE00, "vs": 0x004B0000, "vsz": 0x0001B47C, "rawsz": 0x0001B600},
    {"name": ".data",  "ptr": 0x004CA400, "vs": 0x004CC000, "vsz": 0x0001BFD8, "rawsz": 0x0001C000},
    {"name": ".bss",   "ptr": 0x004E6400, "vs": 0x004E8000, "vsz": 0x00007FD0, "rawsz": 0x00000000},
    {"name": ".idata", "ptr": 0x004E6400, "vs": 0x004F0000, "vsz": 0x0000443A, "rawsz": 0x00004600},
    {"name": ".tls",   "ptr": 0x004EAA00, "vs": 0x004F5000, "vsz": 0x00000048, "rawsz": 0x00000000},
    {"name": ".rdata", "ptr": 0x004EAA00, "vs": 0x004F6000, "vsz": 0x00000018, "rawsz": 0x00000200},
    {"name": ".reloc", "ptr": 0x004EAC00, "vs": 0x004F7000, "vsz": 0x0005C610, "rawsz": 0x0005C800},
    {"name": ".rsrc",  "ptr": 0x00547400, "vs": 0x00554000, "vsz": 0x004F7400, "rawsz": 0x004F7400},
]

def va_to_file_offset(va):
    for s in sections:
        if s["vs"] <= va < s["vs"] + s["vsz"]:
            return s["ptr"] + (va - s["vs"])
    return None

# --- Part 1: Disassemble 0x34AE60 to 0x34AF20 ---
start = 0x0034AE60
end = 0x0034AF20
chunk = data[start:end]
md = Cs(CS_ARCH_X86, CS_MODE_32)
print("=== Disassembly file offset 0x{:08X} - 0x{:08X} ===".format(start, end))
for insn in md.disasm(chunk, start):
    mark = ""
    if insn.address == 0x0034AE76:
        mark = "  <-- mov edx, 0x9c40 (40000)"
    if insn.address == 0x0034AE8A:
        mark = "  <-- fcompp"
    if insn.address == 0x0034AE90:
        mark = "  <-- jbe (conditional jump after fcompp)"
    if insn.address == 0x0034AE9E:
        mark = "  <-- fistp (clamp store on not-taken branch)"
    print("  0x{:08X}: {} {}".format(insn.address, insn.mnemonic, insn.op_str), mark)

# --- Part 2: Read the constant at VA 0x74bb08 ---
va_const = 0x74bb08
foff_const = va_to_file_offset(va_const)
print("\n=== Constant at VA 0x{:08X} ===".format(va_const))
print("  VA -> file offset: 0x{:08X}".format(foff_const if foff_const is not None else None))

if foff_const is not None:
    fbytes = data[foff_const:foff_const+4]
    dbytes = data[foff_const:foff_const+8]
    f_val = struct.unpack("<f", fbytes)[0]
    d_val = struct.unpack("<d", dbytes)[0]
    print("  4 bytes (float): {}".format(" ".join("{:02X}".format(b) for b in fbytes)))
    print("  as float32:      {!r}".format(f_val))
    print("  8 bytes (double): {}".format(" ".join("{:02X}".format(b) for b in dbytes)))
    print("  as float64:      {!r}".format(d_val))
    print("  40000 * float32  = {!r}".format(40000 * f_val))
    print("  40000 * float64  = {!r}".format(40000 * d_val))
