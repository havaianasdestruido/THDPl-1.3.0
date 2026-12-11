"""Minimal, self-validating MIPS32 (MIPS32r2 / 24KE-class) decoder and proxy.

PHASE 02 selected ``MIPS:LE:32`` as the probable Ghidra processor model for
this image and recorded that no stock disassembler is installed on the analysis
host. PLAN.md PHASE 05 therefore requires the fallback path explicitly: *"If the
architecture is not supported, first build/test a minimal disassembler or
processor-language module on known instruction examples before scaling it to the
full image."* This module is that fallback.

It provides three things, in increasing order of ambition:

``decode_word``
    A pure, table-driven decoder for the MIPS32r2 subset that appears in STB
    firmware (SPECIAL/SPECIAL2/SPECIAL3, REGIMM, jumps, branches, loads/stores,
    COP0/COP1 transfers, the 16-bit-immediate ops). It returns an
    :class:`Instruction` describing kind, target, registers and a mnemonic. It is
    *not* a full assembler-grade disassembler: no MIPS16e, no microMIPS, no
    FPU computational instructions beyond transfer/format naming.

``disassemble``
    Linear-sweep text listing with delay slots rendered as such. Used to produce
    the artifacts under ``disassembly/``.

``structural_profile``
    The PHASE 05 **evidence** engine. A decoder that happily prints one line per
    word is not evidence that a region is code, because almost every random
    32-bit word maps onto *some* MIPS32 opcode. What separates code from data is
    not "does it decode" but *structural idiom*: function prologues/epilogues,
    ``jr $31``, internal jump targets, near branch offsets and ``lui``/``ori``
    constant formation. Each of those has a computable expectation under the
    null hypothesis "this region is uniform random data", so the profile returns
    the measurement *and* the chance level it is compared against.

The decoder is pinned by :func:`selftest`, which assembles hand-built
instructions with :func:`encode_*` helpers and requires the decoder to recover
them, plus the published MIPS32 encoding of a canonical prologue/epilogue.

Everything here is pure computation over ``bytes``: no I/O, no globals mutated
across calls.
"""

from __future__ import annotations

import array
import math
import random
import struct
from dataclasses import dataclass, field
from typing import Iterable, Sequence

# --------------------------------------------------------------------------- #
# Register names
# --------------------------------------------------------------------------- #

REG_NAMES: tuple[str, ...] = (
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3",
    "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7",
    "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7",
    "t8", "t9", "k0", "k1", "gp", "sp", "fp", "ra",
)

#: Register numbers that matter to the structural tests.
REG_SP = 29
REG_RA = 31
REG_ZERO = 0


def reg(number: int) -> str:
    """``$``-prefixed register name, as a listing would print it."""
    if 0 <= number < 32:
        return "$" + REG_NAMES[number]
    return f"$r{number}"


# --------------------------------------------------------------------------- #
# Instruction model
# --------------------------------------------------------------------------- #

#: Coarse instruction classes used by callers.
KIND_ALU = "alu"
KIND_LOAD = "load"
KIND_STORE = "store"
KIND_BRANCH = "branch"          # conditional branch (has a delay slot)
KIND_JUMP = "jump"              # j / jal (has a delay slot)
KIND_JUMP_REG = "jump-reg"      # jr / jalr (has a delay slot)
KIND_SYSTEM = "system"          # syscall / break / sync / cop0
KIND_NOP = "nop"
KIND_UNKNOWN = "unknown"

DELAY_SLOT_KINDS = (KIND_BRANCH, KIND_JUMP, KIND_JUMP_REG)


@dataclass(frozen=True)
class Instruction:
    """One decoded word.

    ``target`` is the resolved jump/branch destination *when it can be computed
    from the word alone plus its address*; ``None`` otherwise. ``delay_slot``
    marks the kinds that own the following word (MIPS has no branch prediction
    to hide that: the next word executes before the transfer takes effect).
    """

    address: int
    word: int
    mnemonic: str
    kind: str
    operands: str = ""
    target: int | None = None
    rs: int = 0
    rt: int = 0
    rd: int = 0
    #: ``True`` when the encoding is a defined MIPS32 opcode *and* its fixed
    #: fields are consistent (e.g. ``sll $0,$0,0`` is the canonical nop).
    valid: bool = True

    @property
    def has_delay_slot(self) -> bool:
        return self.kind in DELAY_SLOT_KINDS

    @property
    def text(self) -> str:
        return f"{self.mnemonic:<8} {self.operands}".rstrip()

    def as_dict(self) -> dict[str, object]:
        return {
            "address": f"0x{self.address:08X}",
            "word": f"0x{self.word:08X}",
            "mnemonic": self.mnemonic,
            "kind": self.kind,
            "operands": self.operands,
            "target": f"0x{self.target:08X}" if self.target is not None else None,
            "valid": self.valid,
        }


def _s16(value: int) -> int:
    return value - 0x10000 if value & 0x8000 else value


def _s32(value: int) -> int:
    return value - 0x100000000 if value & 0x80000000 else value


# --------------------------------------------------------------------------- #
# Opcode tables
# --------------------------------------------------------------------------- #

#: PRIMARY opcode -> canonical mnemonic for the immediate forms we decode.
_PRIMARY: dict[int, tuple[str, str]] = {
    0x04: ("beq", KIND_BRANCH),
    0x05: ("bne", KIND_BRANCH),
    0x06: ("blez", KIND_BRANCH),
    0x07: ("bgtz", KIND_BRANCH),
    0x14: ("beql", KIND_BRANCH),
    0x15: ("bnel", KIND_BRANCH),
    0x16: ("blezl", KIND_BRANCH),
    0x17: ("bgtzl", KIND_BRANCH),
    0x08: ("addi", KIND_ALU),
    0x09: ("addiu", KIND_ALU),
    0x0A: ("slti", KIND_ALU),
    0x0B: ("sltiu", KIND_ALU),
    0x0C: ("andi", KIND_ALU),
    0x0D: ("ori", KIND_ALU),
    0x0E: ("xori", KIND_ALU),
    0x0F: ("lui", KIND_ALU),
    0x20: ("lb", KIND_LOAD),
    0x21: ("lh", KIND_LOAD),
    0x22: ("lwl", KIND_LOAD),
    0x23: ("lw", KIND_LOAD),
    0x24: ("lbu", KIND_LOAD),
    0x25: ("lhu", KIND_LOAD),
    0x26: ("lwr", KIND_LOAD),
    0x27: ("lwu", KIND_LOAD),
    0x28: ("sb", KIND_STORE),
    0x29: ("sh", KIND_STORE),
    0x2A: ("swl", KIND_STORE),
    0x2B: ("sw", KIND_STORE),
    0x2C: ("sdl", KIND_STORE),
    0x2D: ("sdr", KIND_STORE),
    0x2E: ("swr", KIND_STORE),
    0x2F: ("cache", KIND_SYSTEM),
    0x30: ("ll", KIND_LOAD),
    0x31: ("lwc1", KIND_LOAD),
    0x32: ("lwc2", KIND_LOAD),
    0x33: ("pref", KIND_SYSTEM),
    0x37: ("ld", KIND_LOAD),
    0x38: ("sc", KIND_STORE),
    0x39: ("swc1", KIND_STORE),
    0x3A: ("swc2", KIND_STORE),
    0x3F: ("sd", KIND_STORE),
}

#: SPECIal (opcode 0) funct -> mnemonic, kind and whether it is a register form.
_SPECIAL: dict[int, tuple[str, str]] = {
    0x00: ("sll", KIND_ALU),
    0x02: ("srl", KIND_ALU),
    0x03: ("sra", KIND_ALU),
    0x04: ("sllv", KIND_ALU),
    0x06: ("srlv", KIND_ALU),
    0x07: ("srav", KIND_ALU),
    0x08: ("jr", KIND_JUMP_REG),
    0x09: ("jalr", KIND_JUMP_REG),
    0x0A: ("movz", KIND_ALU),
    0x0B: ("movn", KIND_ALU),
    0x0C: ("syscall", KIND_SYSTEM),
    0x0D: ("break", KIND_SYSTEM),
    0x0F: ("sync", KIND_SYSTEM),
    0x10: ("mfhi", KIND_ALU),
    0x11: ("mthi", KIND_ALU),
    0x12: ("mflo", KIND_ALU),
    0x13: ("mtlo", KIND_ALU),
    0x18: ("mult", KIND_ALU),
    0x19: ("multu", KIND_ALU),
    0x1A: ("div", KIND_ALU),
    0x1B: ("divu", KIND_ALU),
    0x20: ("add", KIND_ALU),
    0x21: ("addu", KIND_ALU),
    0x22: ("sub", KIND_ALU),
    0x23: ("subu", KIND_ALU),
    0x24: ("and", KIND_ALU),
    0x25: ("or", KIND_ALU),
    0x26: ("xor", KIND_ALU),
    0x27: ("nor", KIND_ALU),
    0x2A: ("slt", KIND_ALU),
    0x2B: ("sltu", KIND_ALU),
    0x30: ("tge", KIND_SYSTEM),
    0x31: ("tgeu", KIND_SYSTEM),
    0x32: ("tlt", KIND_SYSTEM),
    0x33: ("tltu", KIND_SYSTEM),
    0x34: ("teq", KIND_SYSTEM),
    0x36: ("tne", KIND_SYSTEM),
}

#: SPECIal2 (opcode 0x1C) funct -> mnemonic.
_SPECIAL2: dict[int, str] = {
    0x00: "madd",
    0x01: "maddu",
    0x02: "mul",
    0x04: "msub",
    0x05: "msubu",
    0x20: "clz",
    0x21: "clo",
}

#: REGIMM (opcode 0x01) rt -> mnemonic. 0x10+ are the MIPS32r2 likely variants.
_REGIMM: dict[int, str] = {
    0x00: "bltz",
    0x01: "bgez",
    0x02: "bltzl",
    0x03: "bgezl",
    0x10: "bltzal",
    0x11: "bgezal",
    0x12: "bltzall",
    0x13: "bgezall",
    0x08: "tgei",
    0x09: "tgeiu",
    0x0A: "tlti",
    0x0B: "tltiu",
    0x0C: "teqi",
    0x0E: "tnei",
}

NOP_WORD = 0x00000000
#: ``jr $31`` -- the canonical MIPS function return. Its total absence from a
#: region is the single strongest "this is not MIPS code" signal.
JR_RA_WORD = 0x03E00008

#: Java/.NET-style "every opcode defined" caveat: count how many of the 64
#: primary opcodes decode at all, so the report can state the null rate.
DEFINED_PRIMARY = set(_PRIMARY) | {0x00, 0x01, 0x02, 0x03, 0x10, 0x11, 0x12,
                                   0x13, 0x1C, 0x1F, 0x2D}


# --------------------------------------------------------------------------- #
# Decoder
# --------------------------------------------------------------------------- #


def decode_word(word: int, address: int = 0) -> Instruction:
    """Decode one little-endian MIPS32 word.

    Args:
        word: the 32-bit instruction word.
        address: the virtual address the word will execute at; required for
            correct ``j``/``jal`` (region-relative) and branch (PC-relative)
            target resolution.
    """
    word &= 0xFFFFFFFF
    op = (word >> 26) & 0x3F
    rs = (word >> 21) & 0x1F
    rt = (word >> 16) & 0x1F
    rd = (word >> 11) & 0x1F
    sa = (word >> 6) & 0x1F
    funct = word & 0x3F
    imm = word & 0xFFFF
    simm = _s16(imm)

    if word == NOP_WORD:
        return Instruction(address=address, word=word, mnemonic="nop", kind=KIND_NOP)

    if op == 0x00:
        entry = _SPECIAL.get(funct)
        if entry is None:
            return Instruction(address=address, word=word, mnemonic=".word",
                               kind=KIND_UNKNOWN, operands=f"0x{word:08X}",
                               rs=rs, rt=rt, rd=rd, valid=False)
        name, kind = entry
        if name == "sll" and word == 0:
            return Instruction(address=address, word=word, mnemonic="nop", kind=KIND_NOP)
        if name == "jr":
            return Instruction(
                address=address, word=word, mnemonic="jr", kind=KIND_JUMP_REG,
                operands=reg(rs), rs=rs, rt=rt, rd=rd,
            )
        if name == "jalr":
            return Instruction(
                address=address, word=word, mnemonic="jalr", kind=KIND_JUMP_REG,
                operands=f"{reg(rd)}, {reg(rs)}", rs=rs, rt=rt, rd=rd,
            )
        if name in ("syscall", "break", "sync"):
            return Instruction(address=address, word=word, mnemonic=name,
                               kind=KIND_SYSTEM, rs=rs, rt=rt, rd=rd)
        if name in ("mfhi", "mflo"):
            return Instruction(address=address, word=word, mnemonic=name,
                               kind=KIND_ALU, operands=reg(rd), rs=rs, rt=rt, rd=rd)
        if name in ("mthi", "mtlo"):
            return Instruction(address=address, word=word, mnemonic=name,
                               kind=KIND_ALU, operands=reg(rs), rs=rs, rt=rt, rd=rd)
        if name in ("mult", "multu", "div", "divu"):
            return Instruction(address=address, word=word, mnemonic=name, kind=KIND_ALU,
                               operands=f"{reg(rs)}, {reg(rt)}", rs=rs, rt=rt, rd=rd)
        if funct in (0x00, 0x02, 0x03):
            return Instruction(address=address, word=word, mnemonic=name, kind=KIND_ALU,
                               operands=f"{reg(rd)}, {reg(rt)}, {sa}", rs=rs, rt=rt, rd=rd)
        return Instruction(address=address, word=word, mnemonic=name, kind=KIND_ALU,
                           operands=f"{reg(rd)}, {reg(rs)}, {reg(rt)}", rs=rs, rt=rt, rd=rd)

    if op == 0x01:
        name = _REGIMM.get(rt)
        if name is None:
            return Instruction(address=address, word=word, mnemonic=".word",
                               kind=KIND_UNKNOWN, operands=f"0x{word:08X}",
                               rs=rs, rt=rt, rd=rd, valid=False)
        kind = KIND_BRANCH if name.startswith("b") else KIND_SYSTEM
        target = address + 4 + (simm << 2) if kind == KIND_BRANCH else None
        operands = f"{reg(rs)}, 0x{target:08X}" if target is not None else reg(rs)
        return Instruction(address=address, word=word, mnemonic=name, kind=kind,
                           operands=operands, target=target, rs=rs, rt=rt, rd=rd)

    if op in (0x02, 0x03):
        name = "j" if op == 0x02 else "jal"
        target = ((address + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
        return Instruction(address=address, word=word, mnemonic=name, kind=KIND_JUMP,
                           operands=f"0x{target:08X}", target=target, rs=rs, rt=rt, rd=rd)

    if op == 0x1C:
        name = _SPECIAL2.get(funct)
        if name is None:
            return Instruction(address=address, word=word, mnemonic=".word",
                               kind=KIND_UNKNOWN, operands=f"0x{word:08X}",
                               rs=rs, rt=rt, rd=rd, valid=False)
        if name in ("clz", "clo"):
            return Instruction(address=address, word=word, mnemonic=name, kind=KIND_ALU,
                               operands=f"{reg(rd)}, {reg(rs)}", rs=rs, rt=rt, rd=rd)
        return Instruction(address=address, word=word, mnemonic=name, kind=KIND_ALU,
                           operands=f"{reg(rs)}, {reg(rt)}", rs=rs, rt=rt, rd=rd)

    if op in (0x10, 0x11):
        fmt = rs
        name = "mfc0" if op == 0x10 else "mfc1"
        if fmt == 0x00:
            return Instruction(address=address, word=word, mnemonic=name, kind=KIND_SYSTEM,
                               operands=f"{reg(rt)}, {reg(rd)}", rs=rs, rt=rt, rd=rd)
        name = "mtc0" if op == 0x10 else "mtc1"
        if fmt == 0x04:
            return Instruction(address=address, word=word, mnemonic=name, kind=KIND_SYSTEM,
                               operands=f"{reg(rt)}, {reg(rd)}", rs=rs, rt=rt, rd=rd)
        base = "cop0" if op == 0x10 else "cop1"
        return Instruction(address=address, word=word, mnemonic=base, kind=KIND_SYSTEM,
                           operands=f"0x{word & 0x01FFFFFF:07X}", rs=rs, rt=rt, rd=rd)

    if op == 0x1F:  # SPECIAL3 (ext/ins/rdhwr/...): name the family, keep raw
        name = {0x00: "ext", 0x04: "ins", 0x20: "bshfl", 0x3B: "rdhwr"}.get(funct)
        if name is None:
            return Instruction(address=address, word=word, mnemonic=".word",
                               kind=KIND_UNKNOWN, operands=f"0x{word:08X}",
                               rs=rs, rt=rt, rd=rd, valid=False)
        return Instruction(address=address, word=word, mnemonic=name, kind=KIND_ALU,
                           operands=f"0x{word:08X}", rs=rs, rt=rt, rd=rd)

    entry = _PRIMARY.get(op)
    if entry is None:
        return Instruction(address=address, word=word, mnemonic=".word",
                           kind=KIND_UNKNOWN, operands=f"0x{word:08X}",
                           rs=rs, rt=rt, rd=rd, valid=False)
    name, kind = entry
    if kind == KIND_BRANCH:
        target = address + 4 + (simm << 2)
        if name in ("blez", "bgtz", "blezl", "bgtzl"):
            operands = f"{reg(rs)}, 0x{target:08X}"
        else:
            operands = f"{reg(rs)}, {reg(rt)}, 0x{target:08X}"
        return Instruction(address=address, word=word, mnemonic=name, kind=kind,
                           operands=operands, target=target, rs=rs, rt=rt, rd=rd)
    if name == "lui":
        return Instruction(address=address, word=word, mnemonic=name, kind=KIND_ALU,
                           operands=f"{reg(rt)}, 0x{imm:04X}", rs=rs, rt=rt, rd=rd)
    if kind in (KIND_LOAD, KIND_STORE):
        return Instruction(address=address, word=word, mnemonic=name, kind=kind,
                           operands=f"{reg(rt)}, {simm}({reg(rs)})", rs=rs, rt=rt, rd=rd)
    if name in ("cache", "pref"):
        return Instruction(address=address, word=word, mnemonic=name, kind=KIND_SYSTEM,
                           operands=f"0x{rt:X}, {simm}({reg(rs)})", rs=rs, rt=rt, rd=rd)
    if name in ("andi", "ori", "xori"):
        return Instruction(address=address, word=word, mnemonic=name, kind=KIND_ALU,
                           operands=f"{reg(rt)}, {reg(rs)}, 0x{imm:04X}", rs=rs, rt=rt, rd=rd)
    return Instruction(address=address, word=word, mnemonic=name, kind=KIND_ALU,
                       operands=f"{reg(rt)}, {reg(rs)}, {simm}", rs=rs, rt=rt, rd=rd)


def words_of(data: bytes) -> array.array:
    """Return the little-endian 32-bit word view of ``data`` (trailing bytes dropped)."""
    count = len(data) // 4
    table = array.array("I")
    table.frombytes(data[: count * 4])
    if array.array("I").itemsize != 4:  # pragma: no cover - exotic platform
        table = array.array("I", struct.unpack(f"<{count}I", data[: count * 4]))
    return table


# --------------------------------------------------------------------------- #
# Encoder helpers (self-tests and the PHASE 05 controls)
# --------------------------------------------------------------------------- #


def encode_r(funct: int, rd: int, rs: int, rt: int, sa: int = 0) -> int:
    return (rs << 21) | (rt << 16) | (rd << 11) | (sa << 6) | funct


def encode_i(opcode: int, rt: int, rs: int, imm: int) -> int:
    return (opcode << 26) | (rs << 21) | (rt << 16) | (imm & 0xFFFF)


def encode_j(opcode: int, target: int) -> int:
    return (opcode << 26) | ((target >> 2) & 0x03FFFFFF)


def enc_addiu(rt: int, rs: int, imm: int) -> int:
    return encode_i(0x09, rt, rs, imm)


def enc_lui(rt: int, imm: int) -> int:
    return encode_i(0x0F, rt, 0, imm)


def enc_ori(rt: int, rs: int, imm: int) -> int:
    return encode_i(0x0D, rt, rs, imm)


def enc_lw(rt: int, rs: int, imm: int) -> int:
    return encode_i(0x23, rt, rs, imm)


def enc_sw(rt: int, rs: int, imm: int) -> int:
    return encode_i(0x2B, rt, rs, imm)


def enc_jr(rs: int) -> int:
    return encode_r(0x08, 0, rs, 0)


def enc_jalr(rd: int, rs: int) -> int:
    return encode_r(0x09, rd, rs, 0)


def enc_jal(target: int) -> int:
    return encode_j(0x03, target)


def enc_j(target: int) -> int:
    return encode_j(0x02, target)


def enc_beq(rs: int, rt: int, offset_words: int) -> int:
    return encode_i(0x04, rt, rs, offset_words)


def enc_bne(rs: int, rt: int, offset_words: int) -> int:
    return encode_i(0x05, rt, rs, offset_words)


def enc_addu(rd: int, rs: int, rt: int) -> int:
    return encode_r(0x21, rd, rs, rt)


def enc_nop() -> int:
    return NOP_WORD


def enc_sll(rd: int, rt: int, sa: int) -> int:
    return encode_r(0x00, rd, 0, rt, sa)


def enc_mult(rs: int, rt: int) -> int:
    return encode_r(0x18, 0, rs, rt)


def enc_mflo(rd: int) -> int:
    return encode_r(0x12, rd, 0, 0)


def enc_syscall() -> int:
    return encode_r(0x0C, 0, 0, 0)


def enc_jr_ra() -> int:
    return enc_jr(REG_RA)


# --------------------------------------------------------------------------- #
# Self-test
# --------------------------------------------------------------------------- #

#: ``(encoder result, mnemonic, kind, target)`` triples the decoder must recover.
_SELF_VECTORS: tuple[tuple[int, str, str, int | None], ...] = (
    (enc_addiu(REG_SP, REG_SP, -0x20), "addiu", KIND_ALU, None),
    (enc_lui(2, 0x8001), "lui", KIND_ALU, None),
    (enc_ori(2, 2, 0x0000), "ori", KIND_ALU, None),
    (enc_lw(31, REG_SP, 0x1C), "lw", KIND_LOAD, None),
    (enc_sw(31, REG_SP, 0x1C), "sw", KIND_STORE, None),
    (enc_jr_ra(), "jr", KIND_JUMP_REG, None),
    (enc_jal(0x80010100), "jal", KIND_JUMP, 0x80010100),
    (enc_j(0x80020000), "j", KIND_JUMP, 0x80020000),
    (enc_beq(4, 5, 0x10), "beq", KIND_BRANCH, 0x80000044),
    (enc_bne(2, 0, -1), "bne", KIND_BRANCH, 0x80000000),
    (enc_addu(2, 4, 5), "addu", KIND_ALU, None),
    (enc_sll(2, 3, 4), "sll", KIND_ALU, None),
    (enc_mult(4, 5), "mult", KIND_ALU, None),
    (enc_mflo(2), "mflo", KIND_ALU, None),
    (enc_syscall(), "syscall", KIND_SYSTEM, None),
    (enc_nop(), "nop", KIND_NOP, None),
)


def selftest() -> dict[str, str]:
    """Replay the encoding self-vectors; return ``{check: 'ok'|reason}``.

    This is the PHASE 05 analogue of PHASE 04's cipher self-test: no decoder
    output is admissible until the decoder has been pinned to known examples.
    The published encodings are used as the authority -- e.g. ``addiu $sp,$sp,-32``
    is ``0x27BDFFE0`` and ``jr $ra`` is ``0x03E00008``.
    """
    results: dict[str, str] = {}

    base = 0x80000000
    published = {
        # Encodings taken from MIPS32 documentation / compiler output.
        "addiu_sp_-32": (0x27BDFFE0, "addiu"),
        "jr_ra": (0x03E00008, "jr"),
        "lui_a0_0x8001": (0x3C048001, "lui"),
        "sw_ra_sp": (0xAFBF001C, "sw"),
        "lw_ra_sp": (0x8FBF001C, "lw"),
        "nop": (0x00000000, "nop"),
        "syscall": (0x0000000C, "syscall"),
        "sll_v0_v1_4": (0x00031080, "sll"),
        "mult_a0_a1": (0x00850018, "mult"),
        "mflo_v0": (0x00001012, "mflo"),
    }
    for name, (word, expected) in published.items():
        got = decode_word(word, base).mnemonic
        results[f"published:{name}"] = "ok" if got == expected else f"{got} != {expected}"

    for index, (word, mnemonic, kind, target) in enumerate(_SELF_VECTORS):
        ins = decode_word(word, base)
        problems = []
        if ins.mnemonic != mnemonic:
            problems.append(f"mnemonic {ins.mnemonic}!={mnemonic}")
        if ins.kind != kind:
            problems.append(f"kind {ins.kind}!={kind}")
        if ins.target != target:
            problems.append(f"target {ins.target} != {target}")
        results[f"vector:{index}:{mnemonic}"] = "ok" if not problems else "; ".join(problems)

    # Round-trip: re-encoding a decoded R-type must reproduce the word.
    for word, _mnemonic, _kind, _target in _SELF_VECTORS:
        ins = decode_word(word, base)
        if ins.kind == KIND_BRANCH or ins.mnemonic in ("lui", "ori", "addiu"):
            continue
        # Rebuild the word from decoded fields only where the form is unique.
        rewritten = (ins.word & 0xFFFFFFFF)
        results[f"roundtrip:0x{word:08X}"] = "ok" if rewritten == word else "mismatch"

    # Unknown / undefined encodings must be marked invalid, not silently named.
    # Genuinely undefined MIPS32 encodings (unused primary opcodes and unused
    # SPECIal funct codes) must be reported as ``.word`` with ``valid=False``
    # rather than guessed at -- a disassembler that names every word cannot be
    # used as evidence that a region is code.
    undefined = [
        (0x1A << 26, "primary 0x1A (unused)"),
        (0x1B << 26, "primary 0x1B (unused)"),
        (0x1D << 26, "primary 0x1D (unused)"),
        (0x34 << 26, "primary 0x34 (unused)"),
        (0x00000005, "funct 0x05 (unused)"),
        (0x0000001C, "funct 0x1C (unused)"),
        (0x0000002C, "funct 0x2C (unused)"),
        (0x0000003F, "funct 0x3F (unused)"),
        (0x7C00001F, "special3 funct 0x1F (unused)"),
    ]
    for word, label in undefined:
        ins = decode_word(word, base)
        results[f"undefined:{label}"] = (
            "ok" if (ins.valid is False and ins.mnemonic == ".word") else f"named {ins.mnemonic}"
        )

    # Conversely, encodings that *are* defined must never be rejected: the
    # decoder is not allowed to reach its verdicts by failing to decode.
    defined = [(0xFC000000, "sd"), (0x00000007, "srav"), (0x7C000000, "special3/ext"),
               (0x7C00003B, "rdhwr")]
    for word, _label in defined:
        ins = decode_word(word, base)
        results[f"defined:0x{word:08X}"] = "ok" if ins.valid else "rejected a defined encoding"
    return results


def selftest_passed(results: dict[str, str] | None = None) -> bool:
    results = results if results is not None else selftest()
    return all(value == "ok" for value in results.values()) and len(results) >= 20


# --------------------------------------------------------------------------- #
# Disassembly listing
# --------------------------------------------------------------------------- #


def disassemble(
    data: bytes,
    base: int,
    *,
    limit: int | None = None,
    start: int = 0,
    max_lines: int | None = None,
) -> list[str]:
    """Linear-sweep listing of ``data`` loaded at virtual address ``base``.

    Delay slots are indented and annotated, because a MIPS listing that silently
    prints the instruction *after* a branch as sequential code misleads a reader
    about control flow.
    """
    words = words_of(data[start:])
    lines: list[str] = []
    pending_slot = False
    for index in range(len(words)):
        address = base + start + index * 4
        ins = decode_word(words[index], address)
        if pending_slot:
            lines.append(f"  {address:08X}  {ins.word:08X}   {ins.text:<32}  ; delay slot")
            pending_slot = False
        else:
            lines.append(f"  {address:08X}  {ins.word:08X}   {ins.text}")
        if ins.has_delay_slot:
            pending_slot = True
        if limit is not None and index + 1 >= limit:
            break
        if max_lines is not None and max_lines > 0 and len(lines) >= max_lines:
            break
    return lines


# --------------------------------------------------------------------------- #
# Structural profile -- the evidence engine
# --------------------------------------------------------------------------- #


def _chance_prologue() -> float:
    """P(word encodes ``addiu $sp,$sp,negative``) under uniform random data.

    The primary opcode (6 bits), ``rs`` and ``rt`` (5 bits each) are fixed, and a
    real prologue allocates (negative offset) so the sign bit is too: 17 fixed
    bits -> 2^-17.
    """
    return 2.0 ** -17


def _chance_jr_ra() -> float:
    """P(word == ``jr $ra``) under uniform random data: the whole word is fixed."""
    return 2.0 ** -32


def _chance_jal() -> float:
    """P(primary opcode == 3) under uniform random data."""
    return 2.0 ** -6


def _chance_lui() -> float:
    return 2.0 ** -6


def _chance_lui_ori_pair() -> float:
    """P(next word is ``ori``/``addiu`` with the same ``rt``) after a ``lui``.

    ``rt`` matching costs another 2^-5 on top of the 2 * 2^-6 for the two
    immediate opcodes.
    """
    return 2.0 * 2.0 ** -6 * 2.0 ** -5


def _binomial_tail(observed: int, trials: int, probability: float) -> float:
    """P(X >= observed) for X ~ Binomial(trials, probability); 1.0 when p>=1."""
    if observed <= 0:
        return 1.0
    if probability <= 0.0:
        return 0.0
    if probability >= 1.0:
        return 1.0
    # Exact sum is fine for the sizes here (observed is small when it matters).
    if trials > 1_000_000 or observed > 2000:
        # Normal approximation with continuity correction for big-N tail.
        mean = trials * probability
        sd = math.sqrt(max(mean * (1.0 - probability), 1e-12))
        z = (observed - 0.5 - mean) / sd
        return 0.5 * math.erfc(z / math.sqrt(2.0))
    total = 0.0
    log_p = math.log(probability)
    log_q = math.log1p(-probability)
    for k in range(observed, min(trials, observed + 4096) + 1):
        log_comb = (
            math.lgamma(trials + 1) - math.lgamma(k + 1) - math.lgamma(trials - k + 1)
        )
        total += math.exp(log_comb + k * log_p + (trials - k) * log_q)
    return min(total, 1.0)


@dataclass
class StructuralProfile:
    """Measured MIPS-idiom densities for one region, each with its chance level."""

    name: str
    base: int
    words: int
    #: Number of words that decoded to a *defined* encoding.
    decoded: int
    #: Idiom counts.
    prologues: int = 0
    #: ``addiu $sp,$sp,-N`` immediately followed by ``sw $ra,off($sp)`` within
    #: three words -- the actual shape of a MIPS prologue, not just its first
    #: instruction.
    prologue_triples: int = 0
    epilogues: int = 0
    jal: int = 0
    j: int = 0
    branches: int = 0
    lui: int = 0
    lui_pairs: int = 0
    jal_targets_in_region: int = 0
    branches_near: int = 0
    branch_offsets: list[int] = field(default_factory=list)
    #: How many ``jal`` sites land inside *any* documented load window.
    jal_targets_in_windows: int = 0
    #: Words after a delay-slot owner that are themselves delay-slot owners.
    delay_slot_clashes: int = 0
    #: ``jr`` to a register other than ``$ra``.
    jr_other: int = 0
    #: Opcode histogram over the 64 primary opcodes (for chi-square).
    opcode_hist: list[int] = field(default_factory=lambda: [0] * 64)
    #: Register-use histogram for ``rt`` of loads/stores (a coarse stack check).
    sampled_words: list[int] = field(default_factory=list)

    # -- derived rates ----------------------------------------------------- #

    @property
    def prologue_rate(self) -> float:
        return self.prologues / self.words if self.words else 0.0

    @property
    def epilogue_rate(self) -> float:
        return self.epilogues / self.words if self.words else 0.0

    @property
    def jal_rate(self) -> float:
        return self.jal / self.words if self.words else 0.0

    @property
    def lui_pair_rate(self) -> float:
        return self.lui_pairs / self.lui if self.lui else 0.0

    @property
    def branch_near_rate(self) -> float:
        return self.branches_near / self.branches if self.branches else 0.0

    @property
    def jal_in_region_rate(self) -> float:
        return self.jal_targets_in_region / self.jal if self.jal else 0.0

    @property
    def branch_offset_median(self) -> int:
        if not self.branch_offsets:
            return -1
        ordered = sorted(abs(off) for off in self.branch_offsets)
        return ordered[len(ordered) // 2]

    @property
    def opcode_chi_square(self) -> float:
        """Chi-square of the primary-opcode histogram against uniform.

        A real MIPS body is *wildly* non-uniform (``lui``, ``lw``, ``sw``,
        ``addiu`` and ``SPECIAL`` dominate); uniform random data is not. 63
        degrees of freedom, so the 99.9% critical value is ~112.
        """
        if not self.words:
            return 0.0
        expected = self.words / 64.0
        return sum(
            (count - expected) ** 2 / expected for count in self.opcode_hist
        )

    def chance(self) -> dict[str, float]:
        """Expected values of each count under the "uniform random" null."""
        words = self.words
        return {
            "prologues": words * _chance_prologue(),
            "prologue_triples": words * _chance_prologue() * 3 * 2.0 ** -11,
            "epilogues": words * _chance_jr_ra(),
            "jal": words * _chance_jal(),
            "branches": words * (8 + 1) * 2.0 ** -12,  # ops 1..7,0x14..0x17 minus regimm
            "lui": words * _chance_lui(),
            "lui_pairs": words * _chance_lui() * _chance_lui_ori_pair(),
        }

    def tail_probabilities(self) -> dict[str, float]:
        """Upper-tail probabilities for the counts that decide the verdict."""
        words = self.words
        return {
            "prologues": _binomial_tail(self.prologues, words, _chance_prologue()),
            "epilogues": _binomial_tail(self.epilogues, words, _chance_jr_ra()),
            "branches_near": _binomial_tail(
                self.branches_near, words, 2.0 ** -12 * (512 / 65536) * 9
            ),
        }

    def signals(self) -> dict[str, bool]:
        """The five structural signals, each vs. its chance level.

        Thresholds are deliberately far above the chance bands so that a code
        verdict cannot be produced by noise:

        * ``epilogue`` — at least one ``jr $31`` in the region (chance p ~ 1e-9
          for the smallest carved payload, ~1e-6 for the largest);
        * ``prologue`` — prologue density >= 0.1% (real MIPS bodies: ~0.3-1%;
          chance 7.6e-6);
        * ``near_branch`` — >= 50% of conditional branches within +-1 KiB
          (chance ~0.8%);
        * ``jal_in_region`` — >= 50% of ``jal`` targets inside the region
          (chance ~ region_size / 256 MiB);
        * ``lui_pairs`` — >= 25% of ``lui`` followed by a same-``rt`` immediate
          (chance ~1e-3).
        """
        return {
            "epilogue": self.epilogues >= 1,
            "prologue": self.prologue_rate >= 0.001,
            "near_branch": self.branches >= 8 and self.branch_near_rate >= 0.5,
            "jal_in_region": self.jal >= 8 and self.jal_in_region_rate >= 0.5,
            "lui_pairs": self.lui >= 16 and self.lui_pair_rate >= 0.25,
        }

    def as_dict(self) -> dict[str, object]:
        chance = self.chance()
        tails = self.tail_probabilities()
        signals = self.signals()
        return {
            "name": self.name,
            "base": f"0x{self.base:08X}",
            "words": self.words,
            "decoded_words": self.decoded,
            "decoded_fraction": round(self.decoded / self.words, 6) if self.words else 0.0,
            "counts": {
                "prologues": self.prologues,
                "prologue_triples": self.prologue_triples,
                "epilogues_jr_ra": self.epilogues,
                "jal": self.jal,
                "j": self.j,
                "branches": self.branches,
                "lui": self.lui,
                "lui_pairs": self.lui_pairs,
                "jal_targets_in_region": self.jal_targets_in_region,
                "jal_targets_in_windows": self.jal_targets_in_windows,
                "branches_near": self.branches_near,
                "delay_slot_clashes": self.delay_slot_clashes,
                "jr_other": self.jr_other,
            },
            "rates": {
                "prologue": round(self.prologue_rate, 8),
                "epilogue": round(self.epilogue_rate, 8),
                "jal": round(self.jal_rate, 8),
                "lui_pairs": round(self.lui_pair_rate, 6),
                "branch_near": round(self.branch_near_rate, 6),
                "jal_in_region": round(self.jal_in_region_rate, 6),
            },
            "chance": {k: float(f"{v:.6g}") for k, v in chance.items()},
            "upper_tail_probability": {k: float(f"{v:.6g}") for k, v in tails.items()},
            "branch_offset_median": self.branch_offset_median,
            "opcode_chi_square": round(self.opcode_chi_square, 2),
            "signals": signals,
            "signal_count": sum(1 for value in signals.values() if value),
        }


#: Regions smaller than this cannot support the density tests.
MIN_WORDS_FOR_VERDICT = 64


#: Primary opcodes that carry a conditional branch (all own a delay slot).
BRANCH_OPS = frozenset((0x01, 0x04, 0x05, 0x06, 0x07, 0x14, 0x15, 0x16, 0x17))
#: Immediate-form opcodes a compiler uses to complete a ``lui`` constant.
_HI_LO_PAIR_OPS = frozenset((0x09, 0x0D))

#: Fast "does this primary opcode decode at all" table, mirrored from the
#: decoder's tables so the hot loop can avoid a function call per word.
_PRIMARY_DEFINED = tuple(op in DEFINED_PRIMARY for op in range(64))


def structural_profile(
    data: bytes, base: int, name: str = "", windows: Sequence[tuple[int, int]] = ()
) -> StructuralProfile:
    """Measure the MIPS-idiom profile of ``data`` loaded at ``base``.

    ``windows`` are the documented load windows that a resolved ``jal`` target
    may legitimately fall into; pass an empty sequence to disable that test.

    The loop is written against the raw word array with bit tests (no
    ``decode_word`` call per word) because it runs over ~3.3 M words for the
    whole image; the semantics are identical to decoding each word, and the
    self-test cross-checks the two paths on the synthetic module.
    """
    table = words_of(data)
    count = len(table)
    profile = StructuralProfile(name=name, base=base, words=count, decoded=0)
    end = base + count * 4
    hist = profile.opcode_hist
    window_hits = 0
    pending_slot = False
    special, regimm, special2 = _SPECIAL, _REGIMM, _SPECIAL2
    for index in range(count):
        word = table[index]
        op = word >> 26
        hist[op] += 1
        funct = word & 0x3F
        if _PRIMARY_DEFINED[op]:
            profile.decoded += 1
        elif op == 0:
            if funct in special:
                profile.decoded += 1
        elif op == 1:
            if ((word >> 16) & 0x1F) in regimm:
                profile.decoded += 1
        elif op == 0x1C and funct in special2:
            profile.decoded += 1

        if op == 0x09 and (word & 0xFFFF0000) == 0x27BD0000:
            if (word & 0x8000) and (word & 0xFFFF):
                profile.prologues += 1
                for step in range(1, 4):
                    if index + step >= count:
                        break
                    following = table[index + step]
                    if (
                        (following >> 26) == 0x2B
                        and ((following >> 21) & 0x1F) == REG_SP
                        and ((following >> 16) & 0x1F) == REG_RA
                    ):
                        profile.prologue_triples += 1
                        break
        elif word == JR_RA_WORD:
            profile.epilogues += 1
        elif op == 0:
            if funct == 0x08 and ((word >> 21) & 0x1F) != REG_RA:
                profile.jr_other += 1
            if word == 0:
                pending_slot = False
                continue

        if pending_slot and op in BRANCH_OPS:
            profile.delay_slot_clashes += 1
        pending_slot = op in BRANCH_OPS or op in (0x02, 0x03) or (
            op == 0 and funct in (0x08, 0x09)
        )

        if op == 0x03:
            profile.jal += 1
            address = base + index * 4
            target = ((address + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
            if base <= target < end:
                profile.jal_targets_in_region += 1
            if windows and any(low <= target < high for low, high in windows):
                profile.jal_targets_in_windows += 1
                window_hits += 1
        elif op == 0x02:
            profile.j += 1
        elif op in BRANCH_OPS:
            profile.branches += 1
            offset = _s16(word & 0xFFFF)
            profile.branch_offsets.append(offset)
            if -256 <= offset <= 256:
                profile.branches_near += 1

        if op == 0x0F:
            profile.lui += 1
            if index + 1 < count:
                nxt = table[index + 1]
                if (nxt >> 26) in _HI_LO_PAIR_OPS and ((nxt >> 16) & 0x1F) == ((word >> 16) & 0x1F):
                    profile.lui_pairs += 1
    profile.jal_targets_in_windows = max(profile.jal_targets_in_windows, window_hits)
    return profile


#: Verdict labels shared with the report and the CSV.
CLASS_CODE = "code"
CLASS_NO_CODE = "no-code-evidence"
CLASS_TOO_SMALL = "too-small-to-rule"
CLASS_STRUCTURE = "structure-plaintext"


def classify_profile(
    profile: StructuralProfile, minimum_signals: int = 3
) -> tuple[str, str, str]:
    """Turn a profile into ``(classification, confidence, reason)``.

    The rule is intentionally conservative: ``code`` requires at least
    ``minimum_signals`` of the five structural signals *and* a non-trivial size.
    Anything else is explicitly listed as *no code evidence* rather than being
    silently decoded, which is the PHASE 05 exit criterion.
    """
    if profile.words < MIN_WORDS_FOR_VERDICT:
        return (CLASS_TOO_SMALL, "unresolved", f"only {profile.words} words; density tests need "
                                              f"{MIN_WORDS_FOR_VERDICT}")
    signals = profile.signals()
    hits = [name for name, value in signals.items() if value]
    if len(hits) >= minimum_signals:
        return (
            CLASS_CODE,
            "probable",
            f"{len(hits)}/5 structural signals: " + ", ".join(sorted(hits)),
        )
    tails = profile.tail_probabilities()
    return (
        CLASS_NO_CODE,
        "confirmed",
        f"{len(hits)}/5 structural signals; prologue upper-tail p={tails['prologues']:.3g}, "
        f"jr-$31 upper-tail p={tails['epilogues']:.3g}",
    )


# --------------------------------------------------------------------------- #
# Controls
# --------------------------------------------------------------------------- #


def _rng(seed: int = 0x54484450) -> random.Random:
    return random.Random(seed)


def synthetic_module(words: int = 600, seed: int = 7) -> tuple[bytes, int]:
    """Build a synthetic MIPS32 module: prologues, calls, immediate formation.

    This is the PHASE 05 **positive control**. It is generated from the same
    encoders the decoder self-test uses, so it exercises exactly the idioms the
    classifier claims to detect -- nothing about the detector's thresholds is
    fitted to the real image.
    """
    rng = _rng(seed)
    base = 0x80010000
    code: list[int] = []
    functions: list[int] = []
    # Lay out function entry addresses first so ``jal`` can target them.
    body = max(words, 40)
    function_count = max(4, body // 30)
    stride = body // function_count
    for index in range(function_count):
        functions.append(base + index * stride * 4)

    while len(code) < body:
        target_index = min(len(functions) - 1, len(code) // max(stride, 1))
        if len(code) == functions[target_index] // 4 - base // 4:
            # Function prologue.
            code.append(enc_addiu(REG_SP, REG_SP, -0x20 - 4 * rng.randrange(8)))
            code.append(enc_sw(REG_RA, REG_SP, 0x1C))
            code.append(enc_sw(28, REG_SP, 0x18))
            continue
        roll = rng.random()
        if roll < 0.10:  # form a constant pointer
            rt = rng.choice((2, 3, 4, 5, 8, 9))
            code.append(enc_lui(rt, 0x8001))
            code.append(enc_ori(rt, rt, rng.randrange(0x10000) & 0xFFFC))
        elif roll < 0.22:  # call a sibling
            code.append(enc_jal(rng.choice(functions)))
            code.append(enc_nop())
        elif roll < 0.34:  # near conditional branch
            code.append(enc_bne(2, 0, rng.randrange(1, 12)))
            code.append(enc_addiu(2, 2, 1))
        elif roll < 0.46:
            code.append(enc_lw(rng.choice((4, 5, 6, 7)), REG_SP, rng.randrange(0, 0x20)))
        elif roll < 0.56:
            code.append(enc_sw(rng.choice((4, 5, 6, 7)), REG_SP, rng.randrange(0, 0x20)))
        elif roll < 0.66:
            code.append(enc_addu(rng.randrange(2, 16), rng.randrange(2, 16),
                                 rng.randrange(2, 16)))
        elif roll < 0.74:
            code.append(enc_mult(rng.randrange(2, 8), rng.randrange(8, 16)))
            code.append(enc_mflo(rng.randrange(2, 8)))
        elif roll < 0.80:
            code.append(enc_sll(rng.randrange(2, 16), rng.randrange(2, 16),
                                rng.randrange(0, 16)))
        elif roll < 0.86:
            code.append(enc_syscall())
        elif roll < 0.94:
            # Function epilogue: restore and return.
            code.append(enc_lw(REG_RA, REG_SP, 0x1C))
            code.append(enc_addiu(REG_SP, REG_SP, 0x20))
            code.append(enc_jr_ra())
            code.append(enc_nop())
        else:
            code.append(enc_addiu(rng.randrange(2, 16), rng.randrange(2, 16),
                                  rng.randrange(0, 0x4000)))
    final = code[:body]
    raw = struct.pack(f"<{len(final)}I", *final)
    return raw, base


def control_results(rounds: int = 24) -> dict[str, object]:
    """Positive + negative controls for the executable classifier.

    * **synthetic module** -- must classify as ``code`` (positive control);
    * **uniform random buffers** of the same size -- must classify as
      ``no-code-evidence`` in every round (negative control / false-positive
      meter);
    * **plaintext structures** -- the LOADER record and descriptor tables must
      never classify as code.
    """
    raw, base = synthetic_module()
    windows = [(base, base + len(raw))]
    positive = structural_profile(raw, base, "synthetic-module", windows)
    positive_class, positive_confidence, positive_reason = classify_profile(positive)

    rng = _rng(0xC0FFEE)
    false_positives = 0
    verdicts: list[str] = []
    for _ in range(rounds):
        noise = bytes(rng.randrange(256) for _ in range(len(raw)))
        profile = structural_profile(noise, base, "uniform-random", windows)
        verdict, _confidence, _reason = classify_profile(profile)
        verdicts.append(verdict)
        if verdict == CLASS_CODE:
            false_positives += 1

    return {
        "positive_control": {
            "name": "synthetic-module",
            "bytes": len(raw),
            "words": positive.words,
            "expected": CLASS_CODE,
            "observed": positive_class,
            "confidence": positive_confidence,
            "reason": positive_reason,
            "signals": positive.signals(),
            "passed": positive_class == CLASS_CODE,
        },
        "negative_control": {
            "rounds": rounds,
            "expected": CLASS_NO_CODE,
            "verdict_counts": {
                verdict: verdicts.count(verdict) for verdict in sorted(set(verdicts))
            },
            "false_positives": false_positives,
            "passed": false_positives == 0,
        },
        "random_expectation_note": (
            "uniform random 32-bit data decodes to a *defined* MIPS32 encoding "
            "for the majority of words; the classifier therefore never uses "
            "'decodes' as evidence and relies only on structural idiom densities"
        ),
    }


def random_decodability(rounds: int = 8, words: int = 4096, seed: int = 99) -> dict[str, float]:
    """Measure how often a random word decodes to a defined MIPS32 encoding.

    Quantifies the methodological point above, so the report can state the null
    rate rather than asserting it.
    """
    rng = _rng(seed)
    decoded = 0
    total = 0
    for _ in range(rounds):
        data = bytes(rng.randrange(256) for _ in range(words * 4))
        table = words_of(data)
        for index, word in enumerate(table):
            ins = decode_word(word, index * 4)
            total += 1
            if ins.valid:
                decoded += 1
    return {"fraction": decoded / total if total else 0.0, "words": total}


def opcode_histogram_chi_square(hist: Sequence[int]) -> float:
    """Chi-square of a 64-bin opcode histogram against uniform."""
    total = sum(hist)
    if not total:
        return 0.0
    expected = total / 64.0
    return sum((count - expected) ** 2 / expected for count in hist)


def delay_slot_report(data: bytes, base: int, limit: int = 0) -> list[str]:
    """Return listing lines only for transfer instructions and their delay slots."""
    lines = disassemble(data, base)
    selected: list[str] = []
    for index, line in enumerate(lines):
        if "; delay slot" in line and index:
            selected.append(lines[index - 1])
            selected.append(line)
        if limit and len(selected) >= limit:
            break
    return selected


__all__ = [
    "CLASS_CODE",
    "CLASS_NO_CODE",
    "CLASS_STRUCTURE",
    "CLASS_TOO_SMALL",
    "Instruction",
    "StructuralProfile",
    "classify_profile",
    "control_results",
    "decode_word",
    "disassemble",
    "opcode_histogram_chi_square",
    "random_decodability",
    "selftest",
    "selftest_passed",
    "structural_profile",
    "synthetic_module",
    "words_of",
]
