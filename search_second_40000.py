from capstone import *

SRC = r"D:\maal\Cheque Writer\CSCheckWriter.exe"
data = open(SRC, "rb").read()

# Section info
sections = {
    ".text":  {"ptr": 0x00000400, "vs": 0x00001000, "vsz": 0x004AE9FC, "rawsz": 0x004AEA00},
    ".rdata": {"ptr": 0x004EAA00, "vs": 0x004F6000, "vsz": 0x00000018, "rawsz": 0x00000200},
}

def find_all(haystack, needle):
    matches = []
    i = 0
    while True:
        i = haystack.find(needle, i)
        if i == -1:
            break
        matches.append(i)
        i += 1
    return matches

# --- Part 1: Second occurrence of 40 9C 00 00 ---
pat_i32 = bytes([0x40, 0x9C, 0x00, 0x00])
sec = sections[".text"]
sec_data = data[sec["ptr"]:sec["ptr"] + sec["rawsz"]]
matches = find_all(sec_data, pat_i32)
print("i32 40000 matches in .text:")
for rel_off in matches:
    abs_foff = sec["ptr"] + rel_off
    rva = sec["vs"] + rel_off
    print("  file_offset: 0x{:08X}  rva: 0x{:08X}".format(abs_foff, rva))

# Pick the one NOT at 0x4AB377
target_foff = None
for rel_off in matches:
    abs_foff = sec["ptr"] + rel_off
    if abs_foff != 0x004AB377:
        target_foff = abs_foff
        break

print("\n=== Target: second occurrence at file_offset 0x{:08X} ===".format(target_foff))

# Disassemble 96 bytes around it (48 before, 48 after roughly)
start = max(0, target_foff - 48)
end = min(len(data), target_foff + 48 + 4)
chunk = data[start:end]
md = Cs(CS_ARCH_X86, CS_MODE_32)
print("\nDisassembly 0x{:08X} - 0x{:08X}:".format(start, end))
for insn in md.disasm(chunk, start):
    mark = "  <-- contains 40 9C 00 00" if insn.address <= target_foff < insn.address + insn.size else ""
    print("  0x{:08X}: {} {}".format(insn.address, insn.mnemonic, insn.op_str), mark)

# Show raw bytes
print("\nRaw bytes around target (file offset 0x{:08X}):".format(target_foff))
bs = data[max(0,target_foff-16):target_foff+20]
print("  " + " ".join("{:02X}".format(b) for b in bs))

# --- Part 2: Search for UTF-16LE string 'Please enter an amount smaller than' ---
target_str = "Please enter an amount smaller than"
needle16 = target_str.encode("utf-16-le")
print("\n=== Searching for UTF-16LE '{}' ===".format(target_str))
print("  needle bytes: {}".format(" ".join("{:02X}".format(b) for b in needle16)))

str_matches = find_all(data, needle16)
print("  matches: {} total".format(len(str_matches)))
for m in str_matches:
    print("    file_offset: 0x{:08X}".format(m))

# Check if any string match is near target_foff (within 0x2000 bytes)
print("\n=== String matches near target 0x{:08X} ===".format(target_foff))
near = [m for m in str_matches if abs(m - target_foff) <= 0x2000]
if near:
    for m in near:
        print("  0x{:08X} (distance 0x{:X} from target)".format(m, abs(m - target_foff)))
else:
    print("  none within 0x2000 bytes")

# Also search for ASCII version
needle_ascii = target_str.encode("ascii")
ascii_matches = find_all(data, needle_ascii)
print("\nASCII version matches: {}".format(len(ascii_matches)))
for m in ascii_matches:
    print("  file_offset: 0x{:08X}".format(m))
    if abs(m - target_foff) <= 0x2000:
        print("    ^^ NEAR target!")

# Show context around nearest string match
if str_matches:
    nearest = min(str_matches, key=lambda m: abs(m - target_foff))
    print("\n=== Context around nearest string match at 0x{:08X} ===".format(nearest))
    s16 = data[nearest:nearest+len(needle16)]
    print("  string bytes: {}".format(" ".join("{:02X}".format(b) for b in s16)))
    print("  decoded: {}".format(s16.decode("utf-16-le", errors="replace")))
    # Disassemble around the string match (it's data, not code, but show bytes)
    sstart = max(0, nearest - 32)
    send = min(len(data), nearest + len(needle16) + 32)
    print("  surrounding bytes:")
    print("   " + " ".join("{:02X}".format(b) for b in data[sstart:send]))
