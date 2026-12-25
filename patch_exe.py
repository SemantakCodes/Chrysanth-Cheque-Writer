import sys
import struct

SRC = r"D:\maal\Cheque Writer\CSCheckWriter.exe"
DST = r"D:\maal\Cheque Writer\CSCheckWriter_patched.exe"
NOP = 0x90

# Patch 1: 0x004AB392  jae 0x4ab426  ->  jmp 0x4ab426 + NOP  (6 bytes, no shift)
# rel32 = 0x4ab426 - (0x4ab392 + 5) = 0x8F
PATCH1_OFF = 0x004AB392
PATCH1_REPL = bytes([0xE9, 0x8F, 0x00, 0x00, 0x00, NOP])   # E9 8F 00 00 00 90
PATCH1_ORIG = bytes([0x0F, 0x83, 0x8E, 0x00, 0x00, 0x00])   # 0F 83 8E 00 00 00

# Patch 2: 0x0034AE90  jbe 0x34aea2  ->  jmp 0x34aea2  (1-byte opcode flip, no shift)
# opcode 76 (jbe short) -> EB (jmp short unconditional), rel8=0x10 unchanged
PATCH2_OFF = 0x0034AE90
PATCH2_REPL = bytes([0xEB])   # jmp short unconditional (rel8=0x10 already in place)
PATCH2_ORIG = bytes([0x76])   # jbe short

def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()

def hex_label(b):
    return " ".join("{:02X}".format(x) for x in b)

def main():
    src = read_bytes(SRC)

    # ---- Verify patch 1 ----
    p1_actual = src[PATCH1_OFF:PATCH1_OFF + len(PATCH1_ORIG)]
    if p1_actual != PATCH1_ORIG:
        print("ERROR: patch1 bytes mismatch at 0x{:08X}: got {}, want {}".format(
            PATCH1_OFF, hex_label(p1_actual), hex_label(PATCH1_ORIG)))
        sys.exit(1)
    print("Patch 1 verified at 0x{:08X}: {} -> {}".format(
        PATCH1_OFF, hex_label(PATCH1_ORIG), hex_label(PATCH1_REPL)))

    # ---- Verify patch 2 ----
    p2_actual = src[PATCH2_OFF:PATCH2_OFF + len(PATCH2_ORIG)]
    if p2_actual != PATCH2_ORIG:
        print("ERROR: patch2 bytes mismatch at 0x{:08X}: got {}, want {}".format(
            PATCH2_OFF, hex_label(p2_actual), hex_label(PATCH2_ORIG)))
        sys.exit(1)
    print("Patch 2 verified at 0x{:08X}: {} -> {} (rel8=0x10 unchanged)".format(
        PATCH2_OFF, hex_label(PATCH2_ORIG), hex_label(PATCH2_REPL)))

    # ---- Show context before patching ----
    print("\n=== BEFORE: patch1 region (0x{:08X}) ===".format(PATCH1_OFF - 6))
    print("  " + hex_label(src[PATCH1_OFF - 6:PATCH1_OFF + len(PATCH1_ORIG) + 10]))
    print("=== BEFORE: patch2 region (0x{:08X}) ===".format(PATCH2_OFF - 4))
    print("  " + hex_label(src[PATCH2_OFF - 4:PATCH2_OFF + len(PATCH2_ORIG) + 8]))

    # ---- Apply both patches (no offset shift) ----
    patched = bytearray(src)
    patched[PATCH1_OFF:PATCH1_OFF + len(PATCH1_REPL)] = PATCH1_REPL
    patched[PATCH2_OFF:PATCH2_OFF + len(PATCH2_REPL)] = PATCH2_REPL

    # ---- Show context after patching ----
    print("\n=== AFTER: patch1 region ===")
    print("  " + hex_label(patched[PATCH1_OFF - 6:PATCH1_OFF + len(PATCH1_REPL) + 10]))
    print("=== AFTER: patch2 region ===")
    print("  " + hex_label(patched[PATCH2_OFF - 4:PATCH2_OFF + len(PATCH2_REPL) + 8]))

    # ---- Verify only intended bytes changed ----
    changed = [i for i in range(len(src)) if src[i] != patched[i]]
    expected = set(range(PATCH1_OFF, PATCH1_OFF + len(PATCH1_REPL))) | \
               set(range(PATCH2_OFF, PATCH2_OFF + len(PATCH2_REPL)))
    spillover = sorted(set(changed) - expected)
    if spillover:
        print("ERROR: unexpected changed offsets: {}".format(spillover))
        sys.exit(1)
    # Ensure all expected range bytes are set correctly (some may be identical, e.g. 0x00->0x00)
    p1_ok = bytes(patched[PATCH1_OFF:PATCH1_OFF + len(PATCH1_REPL)]) == PATCH1_REPL
    p2_ok = bytes(patched[PATCH2_OFF:PATCH2_OFF + len(PATCH2_REPL)]) == PATCH2_REPL
    if not (p1_ok and p2_ok):
        print("ERROR: patch bytes not applied correctly")
        sys.exit(1)

    with open(DST, "wb") as f:
        f.write(patched)

    print("\nWrote {} ({} bytes)".format(DST, len(patched)))
    print("Patch 1: 0x{:08X}: {} -> {}".format(PATCH1_OFF, hex_label(PATCH1_ORIG), hex_label(PATCH1_REPL)))
    print("Patch 2: 0x{:08X}: {} -> {}  (rel8=0x10 kept, target 0x34aea2 unchanged)".format(
        PATCH2_OFF, hex_label(PATCH2_ORIG), hex_label(PATCH2_REPL)))
    print("All file offsets preserved (no shift).")

if __name__ == "__main__":
    main()
