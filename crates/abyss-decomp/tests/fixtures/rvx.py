#!/usr/bin/env python3
"""Encodings of RISC-V instructions outside the vector extension, for the decoder test
(see build.sh rvx): every compressed instruction, and the opcodes the scalar
extensions of the RVA23 profiles live in, the optional and the privileged ones
included.

  rvx.py words   every encoding worth looking at, as assembler `.insn` lines
  rvx.py pick    stdin: "address<TAB>word<TAB>text" as llvm-objdump printed them;
                 stdout: the checked-in selection, a few of every mnemonic and a sample
                 of the words objdump does not know
"""
import sys


def words():
    w16 = [w for w in range(65536) if w & 3 != 3]
    w32 = set()

    def add(x):
        w32.add(x & 0xFFFFFFFF)

    regs3 = [(10, 11, 12), (0, 0, 2), (0, 0, 3), (0, 0, 4), (0, 0, 5), (0, 0, 6), (10, 11, 0), (0, 11, 12), (10, 0, 12), (0, 0, 0), (1, 2, 3)]
    # Register-register operations, also the atomic ones
    for opc in (0x33, 0x3B, 0x2F):
        for f7 in range(128):
            for f3 in range(8):
                for rd, rs1, rs2 in regs3:
                    add((f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | opc)
    # Operations with an immediate: every immediate, since many select an instruction
    for opc in (0x13, 0x1B):
        for f3 in range(8):
            for imm in range(4096):
                for rd, rs1 in ((10, 11), (0, 11), (10, 0)):
                    add((imm << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | opc)
    for f3 in range(8):
        for imm in range(4096):
            for rd, rs1 in ((0, 0), (0, 10), (5, 10), (5, 0)):
                add((imm << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | 0x0F)
    # System: environment calls, may-be-operations (whose names depend on the
    # registers), and the control and status registers by number
    for imm in range(4096):
        for rd, rs1 in ((0, 0), (10, 11), (0, 11), (10, 0)):
            add((imm << 20) | (rs1 << 15) | (rd << 7) | 0x73)
        for rd in (0, 1, 5, 10):
            for rs1 in (0, 1, 5, 11):
                add((imm << 20) | (rs1 << 15) | (4 << 12) | (rd << 7) | 0x73)
        for f3 in (1, 2, 3, 5, 6, 7):
            for rd, rs1 in ((10, 11), (0, 11), (10, 0)):
                add((imm << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | 0x73)
    # Floating point
    for f7 in range(128):
        for rs2 in range(32):
            for f3 in range(8):
                add((f7 << 25) | (rs2 << 20) | (11 << 15) | (f3 << 12) | (10 << 7) | 0x53)
    for f7 in (0x78, 0x79, 0x7A, 0x7B):
        for rs1 in range(32):
            for rs2 in (0, 1, 2):
                add((f7 << 25) | (rs2 << 20) | (rs1 << 15) | (10 << 7) | 0x53)
    for opc in (0x43, 0x47, 0x4B, 0x4F):
        for hi in range(128):
            for f3 in range(8):
                add((hi << 25) | (12 << 20) | (11 << 15) | (f3 << 12) | (10 << 7) | opc)
    # Loads, stores, branches and jumps
    for opc in (0x03, 0x23, 0x63, 0x67, 0x07, 0x27):
        for f3 in (1, 2, 3, 4) if opc in (0x07, 0x27) else range(8):
            for imm in (0, 1, 4, 0x7FF, 0x800, 0xFFF, 0x555, 0x7E0):
                for rd, rs1, rs2 in regs3:
                    add((imm << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | opc)
                    add(((imm >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | ((imm & 31) << 7) | opc)
    for opc in (0x37, 0x17, 0x6F):
        for hi in (0, 1, 0x80000, 0xFFFFF, 0x12345):
            for rd in (0, 1, 10):
                add((hi << 12) | (rd << 7) | opc)
    return w16, sorted(w32)


def pick(lines):
    seen = {}
    unknown = 0
    for line in lines:
        parts = line.rstrip("\n").split("\t", 2)
        if len(parts) < 3:
            continue
        addr, word, text = parts
        text = " ".join(text.split())
        if text == "<unknown>":
            unknown += 1
            if unknown % 997 == 0:
                print(f"{addr}\t{word}\t{text}")
            continue
        # A few of each mnemonic: one for each number of operands.
        key = (text.split()[0], text.count(","), len(word))
        seen[key] = seen.get(key, 0) + 1
        if seen[key] <= 2:
            print(f"{addr}\t{word}\t{text}")


if __name__ == "__main__":
    if sys.argv[1:] == ["words"]:
        w16, w32 = words()
        print(".text")
        for w in w16:
            print(f".insn 2, 0x{w:04x}")
        for w in w32:
            print(f".insn 4, 0x{w:08x}")
    elif sys.argv[1:] == ["pick"]:
        pick(sys.stdin)
    else:
        sys.exit(__doc__)
