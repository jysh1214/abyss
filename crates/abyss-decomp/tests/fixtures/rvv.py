#!/usr/bin/env python3
"""Encodings of the RISC-V vector extension and of vector cryptography for the decoder
test (see build.sh rvv).

  rvv.py words   every encoding worth looking at, as assembler `.insn` lines
  rvv.py pick    stdin: "word<TAB>text" as llvm-objdump printed them; stdout: the
                 checked-in selection, a few of every mnemonic and a sample of the
                 words objdump does not know
"""
import sys


def words():
    out = set()
    # Arithmetic (OP-V): every funct6 / funct3 / vm with each register field run
    # through all its values, since several encodings are selected by a register field.
    for f3 in range(7):
        for f6 in range(64):
            for vm in range(2):
                base = (f6 << 26) | (vm << 25) | (f3 << 12) | 0x57
                for s1 in range(32):
                    out.add(base | (9 << 20) | (s1 << 15) | (8 << 7))
                for vs2 in range(32):
                    out.add(base | (vs2 << 20) | (10 << 15) | (8 << 7))
                for vd, vs2, s1 in ((0, 0, 0), (31, 0, 0), (0, 8, 9), (1, 2, 3), (31, 30, 29), (8, 8, 8), (0, 0, 1), (4, 0, 0)):
                    out.add(base | (vs2 << 20) | (s1 << 15) | (vd << 7))
    # Vector cryptography (OP-VE): laid out like the arithmetic.
    for f3 in range(8):
        for f6 in range(64):
            for vm in range(2):
                base = (f6 << 26) | (vm << 25) | (f3 << 12) | 0x77
                for s1 in range(32):
                    out.add(base | (9 << 20) | (s1 << 15) | (8 << 7))
                for vs2 in range(32):
                    out.add(base | (vs2 << 20) | (10 << 15) | (8 << 7))
                for vd, vs2, s1 in ((0, 0, 0), (31, 0, 0), (0, 8, 9), (1, 2, 3), (31, 30, 29), (8, 8, 8), (0, 0, 1), (4, 0, 0)):
                    out.add(base | (vs2 << 20) | (s1 << 15) | (vd << 7))
    # Whole-register moves: the registers must start a group.
    for s1 in (0, 1, 3, 7):
        for vd in range(32):
            for vs2 in (8, 9, 10, 12, 16):
                out.add((0x27 << 26) | (1 << 25) | (vs2 << 20) | (s1 << 15) | (3 << 12) | (vd << 7) | 0x57)
    # vsetvli, vsetivli, vsetvl
    for z in range(2048):
        out.add((z << 20) | (11 << 15) | (7 << 12) | (12 << 7) | 0x57)
    for z in range(1024):
        out.add((3 << 30) | (z << 20) | (17 << 15) | (7 << 12) | (12 << 7) | 0x57)
    for hi in range(128):
        for rd, rs1, rs2 in ((0, 0, 0), (5, 6, 7), (0, 6, 7), (5, 0, 7), (5, 6, 0)):
            out.add((hi << 25) | (rs2 << 20) | (rs1 << 15) | (7 << 12) | (rd << 7) | 0x57)
    # Loads and stores
    for opc in (0x07, 0x27):
        for width in (0, 5, 6, 7):
            for nf in range(8):
                for mew in range(2):
                    for mop in range(4):
                        for vm in range(2):
                            for f5 in range(32):
                                for vd in (8, 9, 10, 12, 31):
                                    if vd != 8 and f5 not in (0, 8, 9, 11, 13, 16):
                                        continue
                                    out.add((nf << 29) | (mew << 28) | (mop << 26) | (vm << 25) | (f5 << 20) | (10 << 15) | (width << 12) | (vd << 7) | opc)
    return sorted(out)


def pick(lines):
    seen = {}
    unknown = 0
    for line in lines:
        word, _, text = line.rstrip("\n").partition("\t")
        text = " ".join(text.split())
        if not word or not text:
            continue
        if text == "<unknown>":
            unknown += 1
            if unknown % 97 == 0:
                print(f"{word}\t{text}")
            continue
        # A few of each mnemonic: one for each number of operands, masked and not.
        key = (text.split()[0], text.count(","), "v0.t" in text)
        seen[key] = seen.get(key, 0) + 1
        if seen[key] <= 2:
            print(f"{word}\t{text}")


if __name__ == "__main__":
    if sys.argv[1:] == ["words"]:
        print(".text")
        for w in words():
            print(f".insn 4, 0x{w:08x}")
    elif sys.argv[1:] == ["pick"]:
        pick(sys.stdin)
    else:
        sys.exit(__doc__)
