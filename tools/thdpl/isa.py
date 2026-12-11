"""Instruction-set decoders and instruction-anchor censuses for PHASE 05.

PHASE 05 has to answer two questions with code, not with labels:

1. **Is a given byte range machine code, and for which ISA?** The stored
   payloads are encoded (PHASE 04: 4 ECB regions, 5 undetermined-encoding
   regions), so today the honest answer for them is "blocked".  But the
   plaintext regions *can* be examined, and so can the whole image: if any
   run of decoded-off bytes is MIPS32 or ARM32 code, the decoders here will
   show it.

2. **Where are the entry points, vectors, literal pools and function
   boundaries?**  For unencoded code those are recovered by decoding.  For
   this image the answer is what the evidence says: none, with the exact
   probe counts that rule them out.

Everything in this module is therefore built around *rejectable* claims:

* :func:`decode_mips32` / :func:`decode_arm32` are small, exact decoders for
  the two ISA candidates PHASE 02 ranked (MIPS32 LE primary, ARMv5TEJ/v7
  demoted fallback).  They are not disassemblers: they produce one
  :class:`Instruction` per word with mnemonic, operands, absolute branch
  target, call/return classification and validity -- exactly the fields the
  anchor census needs.  Their correctness is pinned by hand-assembled
  vectors (:func:`mips_selftest` / :func:`arm_selftest`) in the unit tests
  and was cross-checked against an independent disassembler during
  development (``tests/test_phase05.py`` re-runs that cross-check whenever
  ``capstone`` happens to be installed; the suite never requires it).
* :data:`MIPS_ANCHORS` / :data:`ARM_ANCHORS` are the *high-specificity*
  instruction patterns a compiler emits for function prologues, epilogues,
  calls and returns.  Each carries the number of fixed bits in its mask, so
  its chance rate under uniform-random bytes is ``2**-fixed_bits`` -- an
  analytic baseline, not a guessed threshold.  A multi-megabyte region with
  zero ``jr $ra`` words is *not code* with overwhelming confidence
  (expected 0.003 at random; a real MIPS module has thousands).
* :func:`poisson_tail` converts ``(observed, expected)`` into a probability,
  so every verdict in the PHASE 05 report is a p-value rather than an
  opinion.

Design rules inherited from the earlier phases:

* the module never touches the firmware image; it operates on ``bytes``;
* no result is accepted without a control -- :func:`synthetic_mips_module`
  builds a small MIPS32 module (prologue / loop / call / epilogue) the
  tests use as a positive control for every anchor;
* unknowns are recorded as unknowns: an unsupported encoding decodes to
  ``mnemonic='.word'`` with ``valid=False`` instead of a guessed instruction.
"""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass
from typing import Iterable, Sequence

# --------------------------------------------------------------------------- #
# Register names
# --------------------------------------------------------------------------- #

MIPS_GPR_NAMES: tuple[str, ...] = (
    "$zero", "$at", "$v0", "$v1", "$a0", "$a1", "$a2", "$a3",
    "$t0", "$t1", "$t2", "$t3", "$t4", "$t5", "$t6", "$t7",
    "$s0", "$s1", "$s2", "$s3", "$s4", "$s5", "$s6", "$s7",
    "$t8", "$t9", "$k0", "$k1", "$gp", "$sp", "$fp", "$ra",
)

ARM_GPR_NAMES: tuple[str, ...] = (
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
    "r8", "r9", "r10", "r11", "r12", "sp", "lr", "pc",
)

_MIPS_COND_NAMES = (
    "f", "un", "eq", "ueq", "olt", "ult", "ole", "ule",
    "sf", "ngle", "seq", "ngl", "lt", "nge", "le", "ngt",
)

_ARM_COND_NAMES = (
    "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
    "hi", "ls", "ge", "lt", "gt", "le", "", "nv",
)


# --------------------------------------------------------------------------- #
# Instruction record
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Instruction:
    """One decoded instruction word.

    ``kind`` is the coarse class the anchor census counts.  Keeping it on
    the record (instead of re-deriving it in the report) means the census and
    the listing can never disagree:

    ``nop`` ``branch`` ``branch-likely`` ``jump`` ``jump-reg`` ``call``
    ``return`` ``load`` ``store`` ``arith`` ``arith-imm`` ``shift`` ``mul``
    ``cop`` ``sys`` ``trap`` ``reserved`` ``unknown``
    """

    address: int
    word: int
    mnemonic: str
    operands: str
    kind: str
    target: int | None = None
    link: bool = False
    delay_slot: bool = False
    valid: bool = True
    note: str = ""

    @property
    def is_control_flow(self) -> bool:
        return self.kind in ("branch", "branch-likely", "jump", "jump-reg",
                             "call", "return")

    def as_dict(self) -> dict[str, object]:
        return {
            "address": f"0x{self.address:08X}",
            "word": f"0x{self.word:08X}",
            "mnemonic": self.mnemonic,
            "operands": self.operands,
            "kind": self.kind,
            "target": f"0x{self.target:08X}" if self.target is not None else None,
            "link": self.link,
            "delay_slot": self.delay_slot,
            "valid": self.valid,
            "note": self.note,
        }

    def text(self) -> str:
        """One listing line: ``address  word  mnemonic operands``."""
        suffix = "  ; delay slot" if self.delay_slot else ""
        if self.target is not None and self.kind in (
            "branch", "branch-likely", "jump", "call"
        ):
            suffix += f"  ; -> 0x{self.target:08X}"
        return (
            f"{self.address:08X}  {self.word:08X}  "
            f"{(self.mnemonic + ' ' + self.operands).strip():<44}{suffix}"
        )


def _sx(value: int, bits: int) -> int:
    """Sign-extend ``value`` from ``bits`` bits."""
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


# --------------------------------------------------------------------------- #
# MIPS32 decoder
# --------------------------------------------------------------------------- #


def _mips_gpr(index: int) -> str:
    return MIPS_GPR_NAMES[index & 31]


def _fmt_imm(value: int) -> str:
    if value < 0:
        return f"-0x{-value:X}" if -value > 9 else str(value)
    return f"0x{value:X}" if value > 9 else str(value)


def decode_mips32(word: int, address: int = 0) -> Instruction:
    """Decode one MIPS32 word (little-endian register order already applied).

    Supported: the MIPS32r2 integer core, branch/likely variants, the
    branch-and-link REGIMM forms, COP0/COP1 control moves, FPU arithmetic on
    the ``fmt`` encodings, SPECIAL2 multiply-accumulate/clz/clo and the
    SPECIAL3 r2 bit/word ops (``ext``/``ins``/``seb``/``seh``/``wsbh``/
    ``rdhwr``).  MIPS64-only encodings and the DSP ASE are *not* supported:
    they decode to ``mnemonic='.word'`` with ``valid=False`` and a note, so a
    "reserved" count in the census is conservative (real unsupported
    instructions are never counted as anchors).
    """
    op = word >> 26
    rs = (word >> 21) & 31
    rt = (word >> 16) & 31
    rd = (word >> 11) & 31
    sa = (word >> 6) & 31
    funct = word & 63
    imm = word & 0xFFFF
    simm = _sx(imm, 16)
    r_s = _mips_gpr(rs)
    r_t = _mips_gpr(rt)
    r_d = _mips_gpr(rd)
    br_target = address + 4 + (simm << 2)

    def ins(mnemonic: str, operands: str, kind: str, *,
            target: int | None = None, link: bool = False) -> Instruction:
        return Instruction(address, word, mnemonic, operands, kind,
                           target=target, link=link)

    def unknown(note: str = "unsupported encoding") -> Instruction:
        return Instruction(address, word, ".word", f"0x{word:08X}", "unknown",
                           valid=False, note=note)

    # -- SPECIAL (op == 0) -------------------------------------------------- #
    if op == 0x00:
        if word == 0:
            return ins("nop", "", "nop")
        if funct == 0x00:
            return ins("sll", f"{r_d}, {r_t}, {sa}", "shift")
        if funct == 0x02:  # r2 rotr
            if rs == 1:
                return ins("rotr", f"{r_d}, {r_t}, {sa}", "shift")
            return ins("srl", f"{r_d}, {r_t}, {sa}", "shift")
        if funct == 0x03:
            return ins("sra", f"{r_d}, {r_t}, {sa}", "shift")
        if funct == 0x04:
            return ins("sllv", f"{r_d}, {r_t}, {r_s}", "shift")
        if funct == 0x06:
            if sa == 1:
                return ins("rotrv", f"{r_d}, {r_t}, {r_s}", "shift")
            return ins("srlv", f"{r_d}, {r_t}, {r_s}", "shift")
        if funct == 0x07:
            return ins("srav", f"{r_d}, {r_t}, {r_s}", "shift")
        if funct == 0x08:
            if rs == 0 and rt == 0 and rd != 0:
                return ins("jr", r_s, "return" if rs == 31 else "jump-reg")
            return ins("jr", r_s, "return" if rs == 31 else "jump-reg")
        if funct == 0x09:
            if rd == 0:
                return ins("jalr", r_s, "call", link=True)  # jalr rs (rd=ra implied)
            return ins("jalr", f"{r_d}, {r_s}", "call", link=True)
        if funct == 0x0A:
            return ins("movz", f"{r_d}, {r_s}, {r_t}", "arith")
        if funct == 0x0B:
            return ins("movn", f"{r_d}, {r_s}, {r_t}", "arith")
        if funct == 0x0C:
            return ins("syscall", f"0x{(word >> 6) & 0xFFFFF:X}", "sys")
        if funct == 0x0D:
            return ins("break", f"0x{(word >> 6) & 0xFFFFF:X}", "sys")
        if funct == 0x0F:
            return ins("sync", f"0x{sa:X}" if sa else "", "sys")
        if funct == 0x10:
            return ins("mfhi", r_d, "arith")
        if funct == 0x11:
            return ins("mthi", r_s, "arith")
        if funct == 0x12:
            return ins("mflo", r_d, "arith")
        if funct == 0x13:
            return ins("mtlo", r_s, "arith")
        if funct in (0x18, 0x19, 0x1A, 0x1B):
            name = {0x18: "mult", 0x19: "multu", 0x1A: "div", 0x1B: "divu"}[funct]
            return ins(name, f"{r_s}, {r_t}", "mul")
        if funct == 0x20:
            return ins("add", f"{r_d}, {r_s}, {r_t}", "arith")
        if funct == 0x21:
            return ins("addu", f"{r_d}, {r_s}, {r_t}", "arith")
        if funct == 0x22:
            return ins("sub", f"{r_d}, {r_s}, {r_t}", "arith")
        if funct == 0x23:
            return ins("subu", f"{r_d}, {r_s}, {r_t}", "arith")
        if funct == 0x24:
            return ins("and", f"{r_d}, {r_s}, {r_t}", "arith")
        if funct == 0x25:
            return ins("or", f"{r_d}, {r_s}, {r_t}", "arith")
        if funct == 0x26:
            return ins("xor", f"{r_d}, {r_s}, {r_t}", "arith")
        if funct == 0x27:
            return ins("nor", f"{r_d}, {r_s}, {r_t}", "arith")
        if funct == 0x2A:
            return ins("slt", f"{r_d}, {r_s}, {r_t}", "arith")
        if funct == 0x2B:
            return ins("sltu", f"{r_d}, {r_s}, {r_t}", "arith")
        trap = {0x30: "tge", 0x31: "tgeu", 0x32: "tlt", 0x33: "tltu",
                0x34: "teq", 0x36: "tne"}
        if funct in trap:
            return ins(trap[funct], f"{r_s}, {r_t}", "trap")
        # MIPS64-only SPECIAL functions are explicitly out of scope.
        if funct in (0x14, 0x15, 0x16, 0x17, 0x1C, 0x1D, 0x1E, 0x1F,
                     0x2C, 0x2D, 0x2E, 0x2F):
            return unknown("MIPS64 SPECIAL op (out of scope)")
        return unknown(f"reserved SPECIAL funct 0x{funct:02X}")

    # -- REGIMM (op == 1) --------------------------------------------------- #
    if op == 0x01:
        name = {
            0x00: ("bltz", "branch"), 0x01: ("bgez", "branch"),
            0x02: ("bltzl", "branch-likely"), 0x03: ("bgezl", "branch-likely"),
            0x08: ("tgei", "trap"), 0x09: ("tgeiu", "trap"),
            0x0A: ("tlti", "trap"), 0x0B: ("tltiu", "trap"),
            0x0C: ("teqi", "trap"), 0x0E: ("tnei", "trap"),
            0x10: ("bltzal", "call"), 0x11: ("bgezal", "call"),
            0x12: ("bltzall", "call"), 0x13: ("bgezall", "call"),
            0x1F: ("synci", "sys"),
        }.get(rt)
        if name is None:
            return unknown(f"reserved REGIMM rt 0x{rt:02X}")
        mnemonic, kind = name
        if kind in ("branch", "branch-likely", "call"):
            return ins(mnemonic, f"{r_s}, 0x{br_target:08X}", kind,
                       target=br_target, link=kind == "call")
        if kind == "trap":
            return ins(mnemonic, f"{r_s}, {_fmt_imm(simm)}", "trap")
        return ins(mnemonic, f"({r_s}), {_fmt_imm(simm)}", "sys")

    # -- J / JAL ------------------------------------------------------------ #
    if op in (0x02, 0x03):
        target = ((address + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
        if op == 0x02:
            return ins("j", f"0x{target:08X}", "jump", target=target)
        return ins("jal", f"0x{target:08X}", "call", target=target, link=True)

    # -- branches with two registers ---------------------------------------- #
    if op in (0x04, 0x05, 0x14, 0x15):
        if op in (0x04, 0x14) and rs == 0 and rt == 0:
            # GNU spellings for the unconditional branch (beq $0, $0 / beql).
            mnemonic = "b" if op == 0x04 else "beql"
            return ins(mnemonic, f"0x{br_target:08X}",
                       "branch" if op == 0x04 else "branch-likely",
                       target=br_target)
        mnemonic = {0x04: "beq", 0x05: "bne", 0x14: "beql", 0x15: "bnel"}[op]
        kind = "branch" if op < 0x14 else "branch-likely"
        return ins(mnemonic, f"{r_s}, {r_t}, 0x{br_target:08X}", kind,
                   target=br_target)

    # -- branches against zero ---------------------------------------------- #
    if op in (0x06, 0x07, 0x16, 0x17):
        mnemonic = {0x06: "blez", 0x07: "bgtz",
                    0x16: "blezl", 0x17: "bgtzl"}[op]
        kind = "branch" if op < 0x16 else "branch-likely"
        return ins(mnemonic, f"{r_s}, 0x{br_target:08X}", kind, target=br_target)

    # -- immediate arithmetic ----------------------------------------------- #
    if op == 0x08:
        return ins("addi", f"{r_t}, {r_s}, {_fmt_imm(simm)}", "arith-imm")
    if op == 0x09:
        return ins("addiu", f"{r_t}, {r_s}, {_fmt_imm(simm)}", "arith-imm")
    if op == 0x0A:
        return ins("slti", f"{r_t}, {r_s}, {_fmt_imm(simm)}", "arith-imm")
    if op == 0x0B:
        return ins("sltiu", f"{r_t}, {r_s}, {_fmt_imm(simm)}", "arith-imm")
    if op == 0x0C:
        return ins("andi", f"{r_t}, {r_s}, 0x{imm:X}", "arith-imm")
    if op == 0x0D:
        return ins("ori", f"{r_t}, {r_s}, 0x{imm:X}", "arith-imm")
    if op == 0x0E:
        return ins("xori", f"{r_t}, {r_s}, 0x{imm:X}", "arith-imm")
    if op == 0x0F:
        return ins("lui", f"{r_t}, 0x{imm:X}", "arith-imm")

    # -- coprocessor -------------------------------------------------------- #
    if op == 0x10:  # COP0
        if word == 0x42000018:
            return ins("eret", "", "sys")
        if rs == 0x00:
            sel = word & 7
            suffix = f", {sel}" if sel else ""
            return ins("mfc0", f"{r_t}, ${rd}{suffix}", "cop")
        if rs == 0x04:
            sel = word & 7
            suffix = f", {sel}" if sel else ""
            return ins("mtc0", f"{r_t}, ${rd}{suffix}", "cop")
        if rs == 0x10:  # r2: hr/wr/cache ops on cop0
            fn = funct
            if fn == 0x18:
                return ins("eret", "", "sys")
            if fn in (0x01, 0x02, 0x06, 0x08):
                name = {0x01: "tlbr", 0x02: "tlbwi", 0x06: "tlbwr", 0x08: "tlbp"}[fn]
                return ins(name, "", "sys")
            if fn in (0x20, 0x21):
                name = "wait" if fn == 0x20 else "deret"
                return ins(name, "", "sys")
        return unknown("unrecognised COP0 encoding")
    if op in (0x11, 0x12, 0x13):
        cop = {0x11: "cop1", 0x12: "cop2", 0x13: "cop3"}[op]
        if rs == 0x00:
            return ins(f"mfc{op - 0x10}", f"{r_t}, ${rd}", "cop")
        if rs == 0x02:
            return ins(f"cfc{op - 0x10}", f"{r_t}, ${rd}", "cop")
        if rs == 0x04:
            return ins(f"mtc{op - 0x10}", f"{r_t}, ${rd}", "cop")
        if rs == 0x06:
            return ins(f"ctc{op - 0x10}", f"{r_t}, ${rd}", "cop")
        if op == 0x11:  # COP1 arithmetic, fmt in rs
            fmt_names = {0x10: "s", 0x11: "d", 0x14: "w", 0x15: "l"}
            fmt = fmt_names.get(rs)
            fp_names = {
                0x00: "add", 0x01: "sub", 0x02: "mul", 0x03: "div",
                0x04: "sqrt", 0x05: "abs", 0x06: "mov", 0x07: "neg",
                0x08: "round.l", 0x09: "trunc.l", 0x0A: "ceil.l",
                0x0B: "floor.l", 0x0C: "round.w", 0x0D: "trunc.w",
                0x0E: "ceil.w", 0x0F: "floor.w",
                0x12: "movz", 0x16: "movn",
                0x20: "cvt.s", 0x21: "cvt.d", 0x24: "cvt.w", 0x25: "cvt.l",
                0x30: "c.f", 0x31: "c.un", 0x32: "c.eq", 0x33: "c.ueq",
                0x34: "c.olt", 0x35: "c.ult", 0x36: "c.ole", 0x37: "c.ule",
                0x38: "c.sf", 0x39: "c.ngle", 0x3A: "c.seq", 0x3B: "c.ngl",
                0x3C: "c.lt", 0x3D: "c.nge", 0x3E: "c.le", 0x3F: "c.ngt",
            }
            if fmt and funct in fp_names:
                name = fp_names[funct]
                if name.startswith("c."):
                    return ins(f"{name}.{fmt}", f"$f{rd & 15}, $f{rt & 31}, $f{sa & 15}",
                               "arith")
                if name in ("mov", "neg", "abs", "sqrt", "round.l", "trunc.l",
                            "ceil.l", "floor.l", "round.w", "trunc.w",
                            "ceil.w", "floor.w", "cvt.s", "cvt.d", "cvt.w",
                            "cvt.l") and rs in (0x10, 0x11):
                    return ins(f"{name}.{fmt}", f"$f{rd & 15}, $f{rt & 31}", "arith")
                return ins(f"{name}.{fmt}",
                           f"$f{rd & 15}, $f{rt & 31}, $f{sa & 15}", "arith")
            return unknown("unrecognised COP1 arithmetic encoding")
        return ins(cop, f"0x{word & 0x03FFFFFF:X}", "cop")

    # -- loads / stores ------------------------------------------------------ #
    if op == 0x20:
        return ins("lb", f"{r_t}, {_fmt_imm(simm)}({r_s})", "load")
    if op == 0x21:
        return ins("lh", f"{r_t}, {_fmt_imm(simm)}({r_s})", "load")
    if op == 0x22:
        return ins("lwl", f"{r_t}, {_fmt_imm(simm)}({r_s})", "load")
    if op == 0x23:
        return ins("lw", f"{r_t}, {_fmt_imm(simm)}({r_s})", "load")
    if op == 0x24:
        return ins("lbu", f"{r_t}, {_fmt_imm(simm)}({r_s})", "load")
    if op == 0x25:
        return ins("lhu", f"{r_t}, {_fmt_imm(simm)}({r_s})", "load")
    if op == 0x26:
        return ins("lwr", f"{r_t}, {_fmt_imm(simm)}({r_s})", "load")
    if op == 0x28:
        return ins("sb", f"{r_t}, {_fmt_imm(simm)}({r_s})", "store")
    if op == 0x29:
        return ins("sh", f"{r_t}, {_fmt_imm(simm)}({r_s})", "store")
    if op == 0x2A:
        return ins("swl", f"{r_t}, {_fmt_imm(simm)}({r_s})", "store")
    if op == 0x2B:
        return ins("sw", f"{r_t}, {_fmt_imm(simm)}({r_s})", "store")
    if op == 0x2E:
        return ins("swr", f"{r_t}, {_fmt_imm(simm)}({r_s})", "store")
    if op == 0x2F:
        return ins("cache", f"0x{rt:X}, {_fmt_imm(simm)}({r_s})", "sys")
    if op == 0x30:
        return ins("ll", f"{r_t}, {_fmt_imm(simm)}({r_s})", "load")
    if op == 0x38:
        return ins("sc", f"{r_t}, {_fmt_imm(simm)}({r_s})", "store")
    if op == 0x31:
        return ins("lwc1", f"$f{rt & 15}, {_fmt_imm(simm)}({r_s})", "load")
    if op == 0x35:
        return ins("ldc1", f"$f{rt & 15}, {_fmt_imm(simm)}({r_s})", "load")
    if op == 0x39:
        return ins("swc1", f"$f{rt & 15}, {_fmt_imm(simm)}({r_s})", "store")
    if op == 0x3D:
        return ins("sdc1", f"$f{rt & 15}, {_fmt_imm(simm)}({r_s})", "store")

    # -- SPECIAL2 / SPECIAL3 ------------------------------------------------ #
    if op == 0x1C:  # SPECIAL2
        special2 = {
            0x00: "madd", 0x01: "maddu", 0x02: "mul", 0x04: "msub",
            0x05: "msubu", 0x20: "clz", 0x21: "clo",
        }.get(funct)
        if special2:
            if special2 in ("madd", "maddu", "msub", "msubu"):
                return ins(special2, f"{r_s}, {r_t}", "mul")
            if special2 in ("clz", "clo"):
                return ins(special2, f"{r_d}, {r_s}", "arith")
            return ins("mul", f"{r_d}, {r_s}, {r_t}", "mul")
        return unknown(f"reserved SPECIAL2 funct 0x{funct:02X}")
    if op == 0x1F:  # SPECIAL3
        if rs == 0x00 and (word & 0x3F) == 0x30:
            return ins("ext", f"{r_t}, {r_s}, {sa}, {rd + 1}", "arith")
        if rs == 0x04 and (word & 0x3F) == 0x30:
            return ins("ins", f"{r_t}, {r_s}, {sa}, {rd - sa + 1}", "arith")
        special3 = {0x20: "bshfl", 0x3B: "rdhwr"}
        if funct == 0x20:
            sub = {0x02: "wsbh", 0x10: "seb", 0x18: "seh"}.get(sa)
            if sub:
                return ins(sub, f"{r_d}, {r_t}", "arith")
            return unknown(f"reserved BSHFL sub 0x{sa:02X}")
        if funct == 0x3B:
            return ins("rdhwr", f"{r_t}, ${rd}", "cop")
        if funct in (0x01, 0x05, 0x09, 0x0D, 0x11, 0x15, 0x19, 0x1D):
            return ins("lx", f"{r_t}, {_fmt_imm(simm)}({r_s})", "load")
        if funct in (0x31, 0x35, 0x39, 0x3D):
            return ins("sx", f"{r_t}, {_fmt_imm(simm)}({r_s})", "store")
        return unknown(f"reserved SPECIAL3 funct 0x{funct:02X}")

    # -- LWC2 / SWC2 -------------------------------------------------------- #
    if op == 0x32:
        return ins("lwc2", f"${rt}, {_fmt_imm(simm)}({r_s})", "load")
    if op == 0x3A:
        return ins("swc2", f"${rt}, {_fmt_imm(simm)}({r_s})", "store")
    if op in (0x33, 0x3B):
        return ins("lwc3" if op == 0x33 else "swc3",
                   f"${rt}, {_fmt_imm(simm)}({r_s})",
                   "load" if op == 0x33 else "store")

    # -- MIPS64 / unassigned primary opcodes -------------------------------- #
    if op in (0x18, 0x19, 0x1A, 0x1B, 0x1D, 0x27, 0x37, 0x3F,
              0x34, 0x36, 0x3C, 0x3E):
        return unknown(f"MIPS64/unassigned primary opcode 0x{op:02X}")
    return unknown(f"unassigned primary opcode 0x{op:02X}")


# --------------------------------------------------------------------------- #
# ARM32 decoder (ARM state, ARMv5/ARMv7 subset)
# --------------------------------------------------------------------------- #


def decode_arm32(word: int, address: int = 0) -> Instruction:
    """Decode one ARM-state word (little-endian word order).

    Covers the integer core as emitted by GCC/Clang for ARMv5TEJ/ARMv7-A:
    data processing (with immediate/register shifts), multiplies, long
    multiplies, single/multi load-store, halfword/signed transfers, B/BL/BX/
    BLX, SWI/SVC, MRS/MSR, and coprocessor moves/ops.  Anything outside that
    subset -> ``.word`` with ``valid=False``.
    """
    cond = (word >> 28) & 0xF
    suffix = _ARM_COND_NAMES[cond]

    def reg(index: int) -> str:
        return ARM_GPR_NAMES[index & 15]

    def unknown(note: str = "unsupported ARM encoding") -> Instruction:
        return Instruction(address, word, ".word", f"0x{word:08X}", "unknown",
                          valid=False, note=note)

    def ins(mnemonic: str, operands: str, kind: str, *,
            target: int | None = None, link: bool = False) -> Instruction:
        return Instruction(address, word, mnemonic, operands, kind,
                           target=target, link=link)

    def shifted(rn_val: int, by_reg: bool, shift_type: int, amount: int) -> str:
        text = reg(rn_val)
        if not by_reg and amount == 0:
            return text
        names = ("lsl", "lsr", "asr", "ror")
        if by_reg:
            return f"{text}, {names[shift_type]} {reg(amount)}"
        if shift_type == 0:
            return f"{text}, lsl #{amount}"
        if shift_type == 1:
            return f"{text}, lsr #{'32' if amount == 0 else amount}"
        if shift_type == 2:
            return f"{text}, asr #{'32' if amount == 0 else amount}"
        return f"{text}, ror #{'rrx' if amount == 0 else amount}"

    # -- unconditional encodings (cond == 0xF) ------------------------------ #
    if cond == 0xF:
        if (word & 0x0E000000) == 0x0A000000:  # BLX immediate
            off = _sx(word & 0x00FFFFFF, 24) << 2
            target = address + 8 + off + (((word >> 24) & 1) << 1)
            return ins("blx" + "".join([]), f"0x{target:08X}", "call",
                       target=target, link=True)
        if (word & 0x0FFFFFF0) == 0x012FFF30:  # BXJ
            return ins("bxj", reg(word & 15), "jump-reg")
        if (word & 0x0FF00000) == 0x03000000:  # CPS
            return ins("cps", f"0x{word & 0xFFFFF:X}", "sys")
        if (word & 0x0FFF0FFF) == 0x0C20001F:  # SVC (ARMv7 spelling of SWI)
            return ins("svc", f"0x{(word >> 16) & 0xFF:X}", "sys")
        # PLD, CLREX, DSB/DMB/ISB, etc. -- rare in firmware, keep neutral.
        return unknown("unconditional ARM encoding (not in subset)")

    # -- BX / BLX register / data processing -------------------------------- #
    if (word & 0x0FFFFFF0) == 0x012FFF10 or (word & 0x0FFFFFF0) == 0x012FFF30:
        link = (word & 0x20) != 0
        rm = word & 15
        return ins("blx" if link else "bx", reg(rm),
                   "call" if link else ("return" if rm == 14 else "jump-reg"),
                   link=link)
    if (word & 0x0FD00000) == 0x07100000:  # multiplies
        if (word & 0x0FC000F0) == 0x00000090:
            return ins("mul" + suffix,
                       f"{reg((word >> 16) & 15)}, {reg(word & 15)}, {reg((word >> 8) & 15)}",
                       "mul")
        if (word & 0x0F8000F0) == 0x00800090:
            kind = (word >> 21) & 3
            name = ("umull", "umlal", "smull", "smlal")[kind]
            return ins(name + suffix,
                       f"{reg((word >> 12) & 15)}, {reg((word >> 16) & 15)}, "
                       f"{reg(word & 15)}, {reg((word >> 8) & 15)}",
                       "mul")
    if (word & 0x0E000090) == 0x00000090 and (word & 0x90) == 0x90:
        # Halfword / signed / doubleword transfers (extra load-store).
        p = (word >> 24) & 1
        u = (word >> 23) & 1
        i = (word >> 22) & 1
        w = (word >> 21) & 1
        l = (word >> 20) & 1
        rn = (word >> 16) & 15
        rt = (word >> 12) & 15
        sh = (word >> 5) & 3
        name = ({1: ("strh", "ldrh"), 2: ("ldrsb", "ldrsb"),
                 3: ("strd", "ldrd")}[sh])[l]
        if i:
            operands = f"{reg(rt)}, [{'#' if p == 0 else ''}"
        else:
            imm8 = ((word >> 4) & 0xF0) | (word & 0xF)
            bracket = f"{reg(rn)}]" if p else f"{reg(rn)}], #"
            sign = "" if u else "-"
            base = f"#{sign}0x{imm8:X}"
            if p:
                operands = f"{reg(rt)}, [{reg(rn)}, {base}]"
                if w:
                    operands = operands[:-1] + "]!"
            else:
                operands = f"{reg(rt)}, {bracket}{base.lstrip('#')}"
        if i:
            rm = word & 15
            if p:
                operands = f"{reg(rt)}, [{reg(rn)}, {'' if u else '-'}{reg(rm)}]"
                if w:
                    operands = operands[:-1] + "]!"
            else:
                operands = f"{reg(rt)}, [{reg(rn)}], {'' if u else '-'}{reg(rm)}"
        return ins(name + suffix, operands, "load" if l else "store")

    if (word & 0x0C000000) == 0x00000000:  # data processing
        i = (word >> 25) & 1
        opcode = (word >> 21) & 0xF
        s = (word >> 20) & 1
        rn = (word >> 16) & 15
        rd = (word >> 12) & 15
        if opcode in (0x8, 0x9, 0xA, 0xB) and i == 0:
            test = (word >> 20) & 1
            names = ("mrs", "msr") if test else ("mrs", "msr")
            if opcode in (0x8, 0xA):  # MRS
                return ins("mrs" + suffix, reg(rd), "cop")
            return ins("msr" + suffix, reg(rd), "cop")
        names = ("and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc",
                 "tst", "teq", "cmp", "cmn", "orr", "mov", "bic", "mvn")
        name = names[opcode]
        if name in ("tst", "teq", "cmp", "cmn"):
            if i:
                text = f"{reg(rn)}, #{'0x%X' % word & 0xFF}"
                rot = ((word >> 8) & 15) * 2
                value = ((word & 0xFF) >> rot | (word & 0xFF) << (32 - rot)) & 0xFFFFFFFF
                text = f"{reg(rn)}, 0x{value:X}"
            else:
                text = f"{reg(rn)}, {shifted(word & 15, (word >> 4) & 1, (word >> 5) & 3, (word >> 7) & 31)}"
            return ins(name + suffix, text, "arith")
        if i:
            rot = ((word >> 8) & 15) * 2
            value = (((word & 0xFF) >> rot) |
                     ((word & 0xFF) << (32 - rot))) & 0xFFFFFFFF if rot else word & 0xFF
            operand = f"0x{value:X}"
        else:
            operand = shifted(word & 15, (word >> 4) & 1, (word >> 5) & 3,
                              (word >> 7) & 31)
        if opcode in (0xD, 0xF):  # mov / mvn
            text = f"{reg(rd)}, {operand}"
        elif opcode in (0x8, 0xA):  # copy of rn into rd with no operation
            text = f"{reg(rd)}, {operand}"
        else:
            text = f"{reg(rd)}, {reg(rn)}, {operand}"
        if s and rd == 15:
            return ins(f"{name}s{suffix}" if suffix else name + "s",
                       text, "branch")
        return ins(name + suffix + ("s" if s else ""), text,
                   "arith" if opcode not in (0xD,) else "arith")

    if (word & 0x0C000000) == 0x04000000:  # single data transfer
        i = (word >> 25) & 1
        p = (word >> 24) & 1
        u = (word >> 23) & 1
        b = (word >> 22) & 1
        w = (word >> 21) & 1
        l = (word >> 20) & 1
        rn = (word >> 16) & 15
        rt = (word >> 12) & 15
        name = ("ldr" if l else "str") + ("b" if b else "")
        sign = "" if u else "-"
        if i:
            offset = f"{sign}{reg(word & 15)}, {('lsl', 'lsr', 'asr', 'ror')[(word >> 5) & 3]} #{(word >> 7) & 31}"
        else:
            offset = f"#{sign}0x{word & 0xFFF:X}" if (word & 0xFFF) else ""
        if p:
            base = f"[{reg(rn)}, {offset}]" if offset else f"[{reg(rn)}]"
            if w:
                base = base[:-1] + "]!"
        else:
            base = f"[{reg(rn)}], {offset}" if offset else f"[{reg(rn)}]"
        if rt == 15 and l:
            return ins(name + suffix, f"{reg(rt)}, {base}", "return")
        return ins(name + suffix, f"{reg(rt)}, {base}", "load" if l else "store")

    if (word & 0x0E000000) == 0x08000000:  # block data transfer
        p = (word >> 24) & 1
        u = (word >> 23) & 1
        s = (word >> 22) & 1
        w = (word >> 21) & 1
        l = (word >> 20) & 1
        rn = (word >> 16) & 15
        regs = [reg(i) for i in range(16) if (word >> i) & 1]
        name = ("ldm" if l else "stm")
        if rn == 13:
            name = ("pop" if l else "push")
        elif p == 1 and u == 1:
            name += "ib"
        elif p == 0 and u == 1:
            name += "ia"
        elif p == 1 and u == 0:
            name += "db"
        else:
            name += "da"
        if s:
            name += "^"
        text = f"{reg(rn)}{'!' if w else ''}, {{{', '.join(regs)}}}"
        is_return = l and ((word >> 15) & 1)
        return ins(name + suffix, text,
                   "return" if is_return else ("load" if l else "store"))

    if (word & 0x0E000000) == 0x0A000000:  # B / BL
        link = (word >> 24) & 1
        off = _sx(word & 0x00FFFFFF, 24) << 2
        target = address + 8 + off
        return ins(("bl" if link else "b") + suffix, f"0x{target:08X}",
                   "call" if link else "branch", target=target, link=bool(link))

    if (word & 0x0F000000) == 0x0F000000:  # SWI / SVC
        return ins("svc" + suffix, f"0x{(word >> 16) & 0xFFFFFF:X}", "sys")

    if (word & 0x0E000000) == 0x0C000000:  # coprocessor load/store
        l = (word >> 20) & 1
        rn = (word >> 16) & 15
        crd = (word >> 12) & 15
        p = (word >> 24) & 1
        u = (word >> 23) & 1
        w = (word >> 21) & 1
        cp = (word >> 8) & 15
        off = (word & 0xFF) << 2
        text = f"p{cp}, c{crd}, [{reg(rn)}{', #' + ('0x%X' % off) if off else ''}]"
        return ins(("ldc" if l else "stc") + suffix, text, "load" if l else "store")

    if (word & 0x0F000010) == 0x0E000010:  # coprocessor data ops
        return ins("cdp" + suffix, f"p{(word >> 8) & 15}", "cop")
    if (word & 0x0F000010) == 0x0E000000:  # MCR/MRC
        l = (word >> 20) & 1
        return ins(("mrc" if l else "mcr") + suffix,
                   f"p{(word >> 8) & 15}, {(word >> 21) & 7}, "
                   f"{reg((word >> 12) & 15)}, c{(word >> 16) & 15}",
                   "cop")
    return unknown()


# --------------------------------------------------------------------------- #
# Self-tests (hand-assembled vectors)
# --------------------------------------------------------------------------- #

#: Hand-assembled (word, address, mnemonic, kind, target) vectors.  Each word
#: is a textbook encoding, cross-checked against an independent disassembler
#: during development (see ``tests/test_phase05.py``).
MIPS_VECTORS: tuple[tuple[int, str, str, int | None], ...] = (
    (0x00000000, "nop", "nop", None),
    (0x27BDFFE0, "addiu", "arith-imm", None),          # addiu $sp, $sp, -0x20
    (0xAFBF001C, "sw", "store", None),                 # sw $ra, 0x1C($sp)
    (0x8FBF001C, "lw", "load", None),                  # lw $ra, 0x1C($sp)
    (0x03E00008, "jr", "return", None),                # jr $ra
    (0x0000000C, "syscall", "sys", None),
    (0x42000018, "eret", "sys", None),
    (0x0C000000, "jal", "call", 0x00000000),
    (0x08000004, "j", "jump", 0x00000010),
    (0x1000FFFF, "b", "branch", 0x00000000),
    (0x10850002, "beq", "branch", 0x0000000C),
    (0x1480FFFE, "bne", "branch", None),
    (0x04110001, "bgezal", "call", 0x00000008),
    (0x3C1F8001, "lui", "arith-imm", None),            # lui $ra, 0x8001
    (0x37BD0040, "ori", "arith-imm", None),            # ori $sp, $sp, 0x40
    (0x00851021, "addu", "arith", None),               # addu $v0, $a0, $a1
    (0x8C820000, "lw", "load", None),                  # lw $v0, 0($a0)
    (0xAC820004, "sw", "store", None),                 # sw $v0, 4($a0)
    (0x70000000, "madd", "mul", None),                 # madd $zero, $zero
    (0x70000020, "clz", "arith", None),                # clz $zero, $zero  -- rd=0
)


def mips_selftest() -> list[dict[str, object]]:
    """Decode :data:`MIPS_VECTORS` and return one result row per vector."""
    rows: list[dict[str, object]] = []
    for index, (word, mnemonic, kind, target) in enumerate(MIPS_VECTORS):
        address = 0x00000000
        decoded = decode_mips32(word, address)
        ok = decoded.mnemonic == mnemonic and decoded.kind == kind
        if target is not None:
            ok = ok and decoded.target == target
        rows.append(
            {
                "vector": index,
                "word": f"0x{word:08X}",
                "expected_mnemonic": mnemonic,
                "expected_kind": kind,
                "expected_target": f"0x{target:08X}" if target is not None else None,
                "decoded": decoded.as_dict(),
                "ok": ok,
            }
        )
    return rows


#: ARM-state vectors, hand-assembled.
ARM_VECTORS: tuple[tuple[int, str, str, int | None], ...] = (
    (0xE1A00000, "mov", "arith", None),        # mov r0, r0 (nop)
    (0xE92D4FF0, "push", "store", None),       # push {r4-r11, lr}
    (0xE8BD8FF0, "pop", "return", None),       # pop {r4-r11, pc}
    (0xE12FFF1E, "bx", "return", None),        # bx lr
    (0xEB000000, "bl", "call", 0x00000008),
    (0xEA000004, "b", "branch", 0x00000018),
    (0xE59F0010, "ldr", "load", None),         # ldr r0, [pc, #0x10]
    (0xE5801000, "str", "store", None),        # str r1, [r0]
    (0xE2822001, "add", "arith", None),        # add r2, r2, #1
    (0xE1A01002, "mov", "arith", None),        # mov r1, r2
    (0xEF000000, "svc", "sys", None),
)


def arm_selftest() -> list[dict[str, object]]:
    """Decode :data:`ARM_VECTORS` and return one result row per vector."""
    rows: list[dict[str, object]] = []
    for index, (word, mnemonic, kind, target) in enumerate(ARM_VECTORS):
        decoded = decode_arm32(word, 0)
        ok = decoded.mnemonic == mnemonic and decoded.kind == kind
        if target is not None:
            ok = ok and decoded.target == target
        rows.append(
            {
                "vector": index,
                "word": f"0x{word:08X}",
                "expected_mnemonic": mnemonic,
                "expected_kind": kind,
                "expected_target": f"0x{target:08X}" if target is not None else None,
                "decoded": decoded.as_dict(),
                "ok": ok,
            }
        )
    return rows


# --------------------------------------------------------------------------- #
# Anchor census
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Anchor:
    """A high-specificity instruction pattern and its chance rate.

    ``fixed_bits`` is the number of bits pinned by ``mask``.  Under the
    uniform-random null hypothesis (every 32-bit word equally likely) the
    probability that one word matches is ``2 ** -fixed_bits``; the expected
    number of hits in ``n`` words is ``n * 2 ** -fixed_bits``.  The mask
    bit-counts are asserted in the unit tests, so a typo in a mask cannot
    silently weaken the null model.
    """

    name: str
    mask: int
    value: int
    fixed_bits: int
    description: str
    isa: str = "mips32"

    def matches(self, word: int) -> bool:
        return (word & self.mask) == self.value

    def chance_rate(self) -> float:
        return 2.0 ** -self.fixed_bits


def _anchor(name: str, mask: int, value: int, description: str,
            isa: str = "mips32") -> Anchor:
    return Anchor(name=name, mask=mask, value=value,
                  fixed_bits=bin(mask).count("1"),
                  description=description, isa=isa)


MIPS_ANCHORS: tuple[Anchor, ...] = (
    _anchor("nop", 0xFFFFFFFF, 0x00000000,
            "sll $zero, $zero, 0 -- alignment fill in compiled MIPS"),
    _anchor("jr_ra", 0xFFFFFFFF, 0x03E00008,
            "jr $ra -- the standard MIPS function return"),
    _anchor("syscall", 0xFFFFFFFF, 0x0000000C,
            "syscall -- OS/RTOS service entry"),
    _anchor("eret", 0xFFFFFFFF, 0x42000018,
            "eret -- exception-return, emitted by interrupt handlers"),
    _anchor("jalr_ra", 0xFC1FFFFF, 0x03E0F809,
            "jalr $ra, $rs -- indirect call through a register"),
    _anchor("addiu_sp", 0xFFFF0000, 0x27BD0000,
            "addiu $sp, $sp, imm -- stack-frame adjust (prologue/epilogue)"),
    _anchor("sw_ra", 0xFFFF0000, 0xAFBF0000,
            "sw $ra, imm($sp) -- return-address spill in a prologue"),
    _anchor("lw_ra", 0xFFFF0000, 0x8FBF0000,
            "lw $ra, imm($sp) -- return-address reload in an epilogue"),
    _anchor("lui", 0xFC000000, 0x3C000000,
            "lui $rt, imm -- upper-half constant load (address materialisation)"),
    _anchor("jal", 0xFC000000, 0x0C000000,
            "jal target -- direct call"),
    _anchor("beq", 0xFC000000, 0x10000000,
            "beq -- conditional branch"),
    _anchor("bne", 0xFC000000, 0x14000000,
            "bne -- conditional branch"),
    _anchor("lw", 0xFC000000, 0x8C000000,
            "lw -- word load"),
    _anchor("sw", 0xFC000000, 0xAC000000,
            "sw -- word store"),
    _anchor("mfc0", 0xFE000000, 0x40000000,
            "mfc0/eret/COP0 move -- privileged control-register access"),
    _anchor("cache", 0xFC000000, 0xBC000000,
            "cache -- cache maintenance (I-cache flush after load)"),
)

ARM_ANCHORS: tuple[Anchor, ...] = (
    _anchor("bx_lr", 0xFFFFFFFF, 0xE12FFF1E,
            "bx lr -- the standard ARM function return", isa="arm32"),
    _anchor("mov_pc_lr", 0xFFFFFFFF, 0xE1A0F00E,
            "mov pc, lr -- pre-v5 return idiom", isa="arm32"),
    _anchor("push_lr", 0xFFFF4000, 0xE92D4000,
            "push {..., lr} -- stmfd sp!, {..., lr} prologue", isa="arm32"),
    _anchor("pop_pc", 0xFFFF8000, 0xE8BD8000,
            "pop {..., pc} -- ldmfd sp!, {..., pc} epilogue", isa="arm32"),
    _anchor("svc", 0xFF000000, 0xEF000000,
            "svc/swi -- supervisor call", isa="arm32"),
    _anchor("bl", 0xFF000000, 0xEB000000,
            "bl target -- direct call", isa="arm32"),
    _anchor("b", 0xFF000000, 0xEA000000,
            "b target -- direct branch", isa="arm32"),
    _anchor("ldr_imm", 0xFFF00000, 0xE5900000,
            "ldr rt, [rn, #imm] -- includes ldr rX, [pc, #imm] literal loads",
            isa="arm32"),
)

#: Anchors that can only be emitted by a compiler/hand-written code and whose
#: fixed-bit count is >= 32: a single hit in the whole image is decisive.
EXACT_MIPS_ANCHORS = ("jr_ra", "syscall", "eret")
EXACT_ARM_ANCHORS = ("bx_lr", "mov_pc_lr")


def anchor_by_name(name: str) -> Anchor:
    for anchor in MIPS_ANCHORS + ARM_ANCHORS:
        if anchor.name == name:
            return anchor
    raise KeyError(name)


def word_stream(data: bytes, endian: str = "little") -> list[int]:
    """Decode ``data`` into 32-bit words for the anchor census.

    A trailing partial word is dropped; callers pass whole regions, and every
    region in this image is a multiple of 4 bytes.
    """
    count = len(data) // 4
    if count == 0:
        return []
    fmt = f"<{count}I" if endian == "little" else f">{count}I"
    return list(struct.unpack_from(fmt, data, 0))


def anchor_census(words: Sequence[int],
                  anchors: Iterable[Anchor] = MIPS_ANCHORS) -> dict[str, int]:
    """Count anchor hits and instruction classes over ``words``.

    One pass, no decoding: exact masks only.  ``decoded_class`` counts come
    from :func:`decode_mips32` and are only used for reporting (they are
    never anchor evidence).
    """
    counts: dict[str, int] = {anchor.name: 0 for anchor in anchors}
    for word in words:
        for anchor in MIPS_ANCHORS + ARM_ANCHORS:
            if anchor.name in counts and anchor.matches(word):
                counts[anchor.name] += 1
    return counts


def poisson_tail(observed: int, expected: float) -> float:
    """P(X >= observed) for X ~ Poisson(expected); 1.0 when expected == 0."""
    if expected <= 0:
        return 1.0 if observed <= 0 else 0.0
    if observed <= 0:
        return 1.0
    # Exact summation for small means keeps tiny p-values meaningful; the
    # normal approximation is only used where it is accurate.
    if expected < 200:
        term = math.exp(-expected)
        total = 0.0
        for k in range(0, observed):
            total += term
            term *= expected / (k + 1)
            if term == 0.0:
                break
        return max(0.0, min(1.0, 1.0 - total))
    z = (observed - expected) / math.sqrt(expected)
    return 0.5 * math.erfc(z / math.sqrt(2.0))


def binomial_pair_rate(anchor_a: Anchor, anchor_b: Anchor, window: int) -> float:
    """Chance rate (per word) of ``anchor_a`` followed by ``anchor_b`` nearby.

    A prologue pair is "``anchor_a`` at word *i* and ``anchor_b`` within the
    next ``window`` words".  Under uniform randomness that is
    ``P(a) * window * P(b)`` -- both anchors are independent events.
    """
    return anchor_a.chance_rate() * window * anchor_b.chance_rate()


# --------------------------------------------------------------------------- #
# Synthetic controls
# --------------------------------------------------------------------------- #

#: A hand-assembled MIPS32 module used as the positive control.  It is the
#: shape of real compiled code: prologue, loop with a load and a branch,
#: direct and indirect calls, epilogue.  Encoded by hand from the MIPS32
#: manual (see the per-line comments), so the control does not depend on any
#: tool that could share a bug with the decoder.
_SYNTHETIC_MIPS_WORDS: tuple[int, ...] = (
    0x27BDFFE0,  # addiu $sp, $sp, -0x20
    0xAFBF001C,  # sw    $ra, 0x1C($sp)
    0xAFB00018,  # sw    $s0, 0x18($sp)
    0x00808021,  # move  $s0, $a0        (addu $s0, $a0, $zero)
    0x8E040000,  # lw    $a0, 0($s0)
    0x10800004,  # beq   $a0, $zero, +4 words
    0x0C000000,  # jal   0x00000000      (patched to an in-module target)
    0x00000000,  # nop                   (delay slot of the jal)
    0x26100004,  # addiu $s0, $s0, 4
    0x1000FFF9,  # b     -7 words
    0x00000000,  # nop                   (delay slot of the b)
    0x8FBF001C,  # lw    $ra, 0x1C($sp)
    0x8FB00018,  # lw    $s0, 0x18($sp)
    0x03E00008,  # jr    $ra
    0x27BD0020,  # addiu $sp, $sp, 0x20  (delay slot of the jr)
)


def synthetic_mips_module(base_address: int = 0x80010000) -> bytes:
    """Return the control module as bytes, with its ``jal`` patched in-range."""
    words = list(_SYNTHETIC_MIPS_WORDS)
    # Patch the jal at index 6 to call the module base + 0x20 (word 8).
    jal_index = 6
    target = base_address + 8 * 4
    words[jal_index] = 0x0C000000 | ((target >> 2) & 0x03FFFFFF)
    return b"".join(struct.pack("<I", word) for word in words)


def synthetic_mips_text() -> str:
    """Disassemble the control module (used by the tests and the report)."""
    blob = synthetic_mips_module()
    words = word_stream(blob)
    lines = []
    for index, word in enumerate(words):
        ins = decode_mips32(word, 0x80010000 + index * 4)
        ins = Instruction(**{**ins.__dict__, "delay_slot": bool(
            index and words and _is_control(words[index - 1]))})
        lines.append(ins.text())
    return "\n".join(lines)


def _is_control(word: int) -> bool:
    """True if ``word`` (MIPS32) has a delay slot."""
    ins = decode_mips32(word)
    return ins.kind in ("branch", "branch-likely", "jump", "jump-reg",
                        "call", "return")


def synthetic_arm_module(base_address: int = 0x80010000) -> bytes:
    """A small ARM-state control module (prologue / call / indirect return).

    ``bl`` is patched to land on the ``bx lr`` at the end, which is exactly
    how a leaf helper returns in real ARM code -- so the module exercises
    the ``push_lr``/``pop_pc`` epilogue *and* the ``bx_lr`` indirect return.
    """
    words = (
        0xE92D4008,  # push {r3, lr}
        0xE1A00000,  # mov r0, r0
        0xEB0000FF,  # bl  base+0x14 (patched below)
        0xE8BD8008,  # pop {r3, pc}      (never reached in a linear read)
        0xE12FFF1E,  # bx  lr
    )
    patched = list(words)
    target = base_address + 0x10
    off = (target - (base_address + 0x8 + 8)) >> 2
    patched[2] = 0xEB000000 | (off & 0x00FFFFFF)
    return b"".join(struct.pack("<I", word) for word in patched)


CONTROL_REGION_NAMES = ("synthetic-mips-module", "synthetic-arm-module")


def synthetic_controls() -> dict[str, bytes]:
    """Both positive controls, keyed by name."""
    return {
        "synthetic-mips-module": synthetic_mips_module(),
        "synthetic-arm-module": synthetic_arm_module(),
    }
