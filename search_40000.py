from capstone import *

SRC = r"D:\maal\Cheque Writer\CSCheckWriter.exe"
data = open(SRC, "rb").read()

# Section info from earlier PE parse
# .text: ptr=0x400 vs=0x1000 rawsz=0x4AEA00
# .rdata: ptr=0x4EAA00 vs=0x4F6000 rawsz=0x200
sections = {
    ".text":  {"ptr": 0x00000400, "vs": 0x00001000, "vsz": 0x004AE9FC, "rawsz": 0x004AEA00},
    ".rdata": {"ptr": 0x004EAA00, "vs": 0x004F6000, "vsz": 0x00000018, "rawsz": 0x00000200},
}

patterns = {
    "i32_40000": bytes([0x40, 0x9C, 0x00, 0x00]),
    "f32_40000": bytes([0x00, 0x40, 0x1C, 0x47]),
    "f64_40000": bytes([0x00, 0x00, 0x00, 0x00, 0x00, 0x88, 0xE3, 0x40]),
}

def find_all(haystack, needle):
    matches = []
    i = 0
    nlen = len(needle)
    while True:
        i = haystack.find(needle, i)
        if i == -1:
            break
        matches.append(i)
        i += 1
    return matches

def rva_to_file_offset(rva):
    for name, s in sections.items():
        if s["vs"] <= rva < s["vs"] + s["vsz"]:
            return s["ptr"] + (rva - s["vs"])
    return None

def file_offset_to_rva(foff):
    for name, s in sections.items():
        if s["ptr"] <= foff < s["ptr"] + s["rawsz"]:
            return s["vs"] + (foff - s["ptr"])
    return None

def disasm_around(foff, radius=24):
    start = max(0, foff - radius)
    end = min(len(data), foff + radius + 4)
    chunk = data[start:end]
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    lines = []
    for insn in md.disasm(chunk, start):
        mark = "  <-- MATCH" if insn.address <= foff < insn.address + insn.size else ""
        lines.append("  0x{:08X}: {} {}".format(insn.address, insn.mnemonic, insn.op_str), mark)
    return "\n".join(lines[0] if False else lines)

def show_match(sec_name, foff, pattern_name, pat):
    rva = file_offset_to_rva(foff)
    print("\n============================================================")
    print("SECTION: {}  pattern: {}  file_offset: 0x{:08X}  rva: 0x{:08X}".format(
        sec_name, pattern_name, foff, rva if rva is not None else "?"))
    print("  bytes: {}".format(" ".join("{:02X}".format(b) for b in pat)))
    # Disassemble 48 bytes centered on match
    start = max(0, foff - 24)
    end = min(len(data), foff + 24 + len(pat))
    chunk = data[start:end]
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    for insn in md.disasm(chunk, start):
        mark = "  <-- contains pattern" if insn.address <= foff < insn.address + insn.size else ""
        print("  0x{:08X}: {} {}".format(insn.address, insn.mnemonic, insn.op_str), mark)

# Search each section
all_matches = []
for sec_name, s in sections.items():
    sec_data = data[s["ptr"]:s["ptr"] + s["rawsz"]]
    for pat_name, pat in patterns.items():
        for rel_off in find_all(sec_data, pat):
            abs_foff = s["ptr"] + rel_off
            all_matches.append((sec_name, abs_foff, pat_name, pat))
            show_match(sec_name, abs_foff, pat_name, pat)

print("\n\n============================================================")
print("TOTAL MATCHES: {}".format(len(all_matches)))
for sec_name, foff, pat_name, pat in all_matches:
    print("  {} 0x{:08X} file_off 0x{:08X}".format(pat_name, file_offset_to_rva(foff) or foff, foff))

print("\n============================================================")
print("CONTEXT: 0x004AB300 to 0x004AB392 (instructions right before mov ebx, 0x9c40 at 0x4AB377)")
start = 0x004AB300
end = 0x004AB392
chunk = data[start:end]
md = Cs(CS_ARCH_X86, CS_MODE_32)
for insn in md.disasm(chunk, start):
    mark = "  <-- mov ebx, 0x9c40" if insn.address == 0x004AB376 else ""
    print("  0x{:08X}: {} {}".format(insn.address, insn.mnemonic, insn.op_str), mark)

print("\n============================================================")
print("CONTEXT: 0x004AB426 to 0x004AB500 (jae target - valid print path, check if ebx copied into amount var)")
start = 0x004AB426
end = 0x004AB500
chunk = data[start:end]
md = Cs(CS_ARCH_X86, CS_MODE_32)
for insn in md.disasm(chunk, start):
    mark = ""
    if "ebx" in insn.op_str:
        mark = "  <-- references ebx"
    print("  0x{:08X}: {} {}".format(insn.address, insn.mnemonic, insn.op_str), mark)
