"""A minimal, self-tested MIPS32 (MIPS32r2, 24KE-class) instruction decoder.

Why a hand-written decoder
--------------------------
PHASE 00's tooling inventory records that no MIPS-capable disassembler exists on
the analysis host: ``objdump`` is built for x86 only (``objdump -i`` lists no
MIPS target) and Ghidra, rizin and radare2 are absent.  PLAN.md anticipates
exactly this situation -- *"If the architecture is not supported, first
build/test a minimal disassembler or processor-language module on known
instruction examples before scaling it to the full image"* -- so this module
provides the MIPS32 subset the analysis needs and pins it with hand-assembled
vectors (:func:`selftest`).

Two levels of API
-----------------
``classify(word, address)``
    Fast, allocation-light classification used by the whole-image census:
    returns ``(mnemonic, category, target, known)`` without formatting
    operands.  This is what lets PHASE 05 decide whether *any* window of the
    image looks like code without pretending that a decode is evidence.
``decode(word, address)``
    Full decode with operand text, used for listings.

The two ladders are written separately for speed, so :func:`selftest`
cross-checks their mnemonics over every vector **and** over a deterministic
pseudo-random sample of the whole 32-bit encoding space; they cannot drift
apart silently.

Scope and honest limits
-----------------------
* Decodes the MIPS32/MIPS32r2 integer ISA (arith/logic/shift/mult/div/trap,
  loads/stores incl. ``ll``/``sc``, branches incl. the ``*l`` likely forms,
  ``j``/``jal``/``jr``/``jalr``, COP0 moves and exceptions, COP1 FPU
  load/stores and arithmetic, SPECIAL2 ``mul``/``madd``/``clz``/``clo`` and
  the common SPECIAL3 forms ``ext``/``ins``/``wsbh``/``seb``/``seh``/
  ``rdhwr``/``synci``).
* Does **not** decode the DSP ASE (a 24KEc feature), MIPS16e/microMIPS, MDMX
  or vendor extensions: such words decode as ordinary words or ``reserved``.
  PHASE 02 recorded no evidence of a compressed MIPS ISA in this image.
* 64-bit MIPS III/IV encodings are labelled ``reserved64`` (``known=False``)
  because they cannot execute on the documented 32-bit core; that makes them
  useful as an "ISA mismatch" signal instead of silently looking like code.
* A decoded word is never proof of an instruction stream -- every 32-bit value
  decodes to something.  Code/data decisions belong to :mod:`thdpl.disasm`.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

# --------------------------------------------------------------------------- #
# Registers and categories
# --------------------------------------------------------------------------- #

REG_NAMES: tuple[str, ...] = (
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3",
    "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7",
    "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7",
    "t8", "t9", "k0", "k1", "gp", "sp", "fp", "ra",
)

#: Register numbers with a conventional ABI role (MIPS o32).
REG_ABI: dict[int, str] = {
    0: "zero", 1: "at", 2: "v0", 3: "v1", 4: "a0", 5: "a1", 6: "a2", 7: "a3",
    8: "t0", 9: "t1", 10: "t2", 11: "t3", 12: "t4", 13: "t5", 14: "t6", 15: "t7",
    16: "s0", 17: "s1", 18: "s2", 19: "s3", 20: "s4", 21: "s5", 22: "s6", 23: "s7",
    24: "t8", 25: "t9", 26: "k0", 27: "k1", 28: "gp", 29: "sp", 30: "fp", 31: "ra",
}

SP = 29
RA = 31

#: Instruction categories.  ``known`` is True for everything that is a real
#: MIPS32/MIPS32r2 encoding; ``reserved*`` marks encodings that are not part of
#: this core's ISA (the ``*64`` suffix means MIPS III/IV only).
CAT_NOP = "nop"
CAT_COMPUTE = "compute"
CAT_COMPUTE_IMM = "compute-imm"
CAT_LOAD = "load"
CAT_STORE = "store"
CAT_BRANCH = "branch"
CAT_BRANCH_LIKELY = "branch-likely"
CAT_JUMP = "jump"
CAT_JUMP_REG = "jump-register"
CAT_CONTROL = "control"
CAT_TARP = "trap"
CAT_SYSTEM = "system"
CAT_COP0 = "cop0"
CAT_FPU = "fpu"
CAT_DSP_COP2 = "cop2"
CAT_RESERVED = "reserved"
CAT_RESERVED64 = "reserved64"

LOAD_CATEGORIES = frozenset({CAT_LOAD, CAT_STORE})
BRANCH_CATEGORIES = frozenset({CAT_BRANCH, CAT_BRANCH_LIKELY})


# --------------------------------------------------------------------------- #
# Field extraction
# --------------------------------------------------------------------------- #


def fields(word: int) -> tuple[int, int, int, int, int, int, int]:
    """Return ``(op, rs, rt, rd, sa, funct, imm)`` for one 32-bit word."""
    return (
        (word >> 26) & 0x3F,
        (word >> 21) & 0x1F,
        (word >> 16) & 0x1F,
        (word >> 11) & 0x1F,
        (word >> 6) & 0x1F,
        word & 0x3F,
        word & 0xFFFF,
    )


def signed_imm(imm: int) -> int:
    """Sign-extend a 16-bit immediate."""
    return imm - 0x10000 if imm & 0x8000 else imm


def branch_target(address: int, imm: int) -> int:
    """PC-relative branch target: ``PC + 4 + (sign_extend(imm) << 2)``.

    MIPS32 has no branch-likely delay-slot reordering here; the arithmetic is
    the plain MIPS32 one and wraps in 32 bits.
    """
    return (address + 4 + (signed_imm(imm) << 2)) & 0xFFFFFFFF


def jump_target(address: int, index26: int) -> int:
    """Region-absolute jump target: high 4 bits of ``PC + 4`` plus ``index << 2``."""
    return (((address + 4) & 0xF0000000) | ((index26 & 0x3FFFFFF) << 2)) & 0xFFFFFFFF


def target_in_range(target: int | None, start: int, end: int) -> bool:
    """True when ``target`` lands inside ``[start, end)`` (4-byte aligned)."""
    if target is None:
        return False
    return start <= target < end and target % 4 == 0


# --------------------------------------------------------------------------- #
# Full decode
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Insn:
    """One decoded instruction (or one labelled non-instruction word)."""

    address: int
    word: int
    mnemonic: str
    operands: str
    category: str
    target: int | None
    delay_slot: bool
    known: bool

    @property
    def text(self) -> str:
        return f"{self.mnemonic} {self.operands}".rstrip()

    def as_dict(self) -> dict[str, object]:
        return {
            "address": f"0x{self.address:08X}",
            "word": f"0x{self.word:08X}",
            "mnemonic": self.mnemonic,
            "operands": self.operands,
            "text": self.text,
            "category": self.category,
            "target": f"0x{self.target:08X}" if self.target is not None else None,
            "delay_slot": self.delay_slot,
            "known": self.known,
        }


def _r(index: int) -> str:
    return "$" + REG_NAMES[index]


def _fmt_imm(value: int) -> str:
    return str(value) if value < 0 else f"0x{value:X}"


def _fmt_hex16(value: int) -> str:
    return f"0x{value:04X}"


_SPECIAL = {
    # funct: (mnemonic, format, category, known)
    0x00: ("sll", "d_rt_sa", CAT_COMPUTE, True),
    0x02: ("srl", "d_rt_sa", CAT_COMPUTE, True),
    0x03: ("sra", "d_rt_sa", CAT_COMPUTE, True),
    0x04: ("sllv", "d_rt_rs", CAT_COMPUTE, True),
    0x06: ("srlv", "d_rt_rs", CAT_COMPUTE, True),
    0x07: ("srav", "d_rt_rs", CAT_COMPUTE, True),
    0x08: ("jr", "rs", CAT_JUMP_REG, True),
    0x09: ("jalr", "d_rs", CAT_JUMP_REG, True),
    0x0A: ("movz", "d_rs_rt", CAT_COMPUTE, True),
    0x0B: ("movn", "d_rs_rt", CAT_COMPUTE, True),
    0x0C: ("syscall", "code", CAT_SYSTEM, True),
    0x0D: ("break", "code", CAT_SYSTEM, True),
    0x0F: ("sync", "sync", CAT_SYSTEM, True),
    0x10: ("mfhi", "d", CAT_COMPUTE, True),
    0x11: ("mthi", "rs", CAT_COMPUTE, True),
    0x12: ("mflo", "d", CAT_COMPUTE, True),
    0x13: ("mtlo", "rs", CAT_COMPUTE, True),
    0x18: ("mult", "rs_rt", CAT_COMPUTE, True),
    0x19: ("multu", "rs_rt", CAT_COMPUTE, True),
    0x1A: ("div", "rs_rt", CAT_COMPUTE, True),
    0x1B: ("divu", "rs_rt", CAT_COMPUTE, True),
    0x20: ("add", "d_rs_rt", CAT_COMPUTE, True),
    0x21: ("addu", "d_rs_rt", CAT_COMPUTE, True),
    0x22: ("sub", "d_rs_rt", CAT_COMPUTE, True),
    0x23: ("subu", "d_rs_rt", CAT_COMPUTE, True),
    0x24: ("and", "d_rs_rt", CAT_COMPUTE, True),
    0x25: ("or", "d_rs_rt", CAT_COMPUTE, True),
    0x26: ("xor", "d_rs_rt", CAT_COMPUTE, True),
    0x27: ("nor", "d_rs_rt", CAT_COMPUTE, True),
    0x2A: ("slt", "d_rs_rt", CAT_COMPUTE, True),
    0x2B: ("sltu", "d_rs_rt", CAT_COMPUTE, True),
    0x2C: ("dadd", "d_rs_rt", CAT_RESERVED64, False),
    0x2D: ("daddu", "d_rs_rt", CAT_RESERVED64, False),
    0x2E: ("dsub", "d_rs_rt", CAT_RESERVED64, False),
    0x2F: ("dsubu", "d_rs_rt", CAT_RESERVED64, False),
    0x30: ("tge", "rs_rt_code", CAT_TARP, True),
    0x31: ("tgeu", "rs_rt_code", CAT_TARP, True),
    0x32: ("tlt", "rs_rt_code", CAT_TARP, True),
    0x33: ("tltu", "rs_rt_code", CAT_TARP, True),
    0x34: ("teq", "rs_rt_code", CAT_TARP, True),
    0x36: ("tne", "rs_rt_code", CAT_TARP, True),
}

_SPECIAL2 = {
    0x00: ("madd", "rs_rt", CAT_COMPUTE, True),
    0x01: ("maddu", "rs_rt", CAT_COMPUTE, True),
    0x02: ("mul", "d_rs_rt", CAT_COMPUTE, True),
    0x04: ("msub", "rs_rt", CAT_COMPUTE, True),
    0x05: ("msubu", "rs_rt", CAT_COMPUTE, True),
    0x20: ("clz", "d_rs", CAT_COMPUTE, True),
    0x21: ("clo", "d_rs", CAT_COMPUTE, True),
    0x3F: ("sdbbp", "code", CAT_SYSTEM, True),
}

_SPECIAL3 = {
    0x00: ("ext", "ext_ins", CAT_COMPUTE, True),
    0x04: ("ins", "ext_ins", CAT_COMPUTE, True),
    0x20: ("bshfl", "bshfl", CAT_COMPUTE, True),
    0x3B: ("rdhwr", "rt_rd", CAT_SYSTEM, True),
}

_REGIMM = {
    0x00: ("bltz", "rs_target", CAT_BRANCH, True),
    0x01: ("bgez", "rs_target", CAT_BRANCH, True),
    0x02: ("bltzl", "rs_target", CAT_BRANCH_LIKELY, True),
    0x03: ("bgezl", "rs_target", CAT_BRANCH_LIKELY, True),
    0x08: ("tgei", "rs_imm", CAT_TARP, True),
    0x09: ("tgeiu", "rs_imm", CAT_TARP, True),
    0x0A: ("tlti", "rs_imm", CAT_TARP, True),
    0x0B: ("tltiu", "rs_imm", CAT_TARP, True),
    0x0C: ("teqi", "rs_imm", CAT_TARP, True),
    0x0E: ("tnei", "rs_imm", CAT_TARP, True),
    0x10: ("bltzal", "rs_target", CAT_BRANCH, True),
    0x11: ("bgezal", "rs_target", CAT_BRANCH, True),
    0x12: ("bltzall", "rs_target", CAT_BRANCH_LIKELY, True),
    0x13: ("bgezall", "rs_target", CAT_BRANCH_LIKELY, True),
    0x1F: ("synci", "synci", CAT_SYSTEM, True),
}

#: Opcode-level table: ``op -> (mnemonic, format, category, known)``.
_OPCODE = {
    0x01: ("regimm", "", CAT_BRANCH, True),
    0x02: ("j", "target", CAT_JUMP, True),
    0x03: ("jal", "target", CAT_JUMP, True),
    0x04: ("beq", "rs_rt_target", CAT_BRANCH, True),
    0x05: ("bne", "rs_rt_target", CAT_BRANCH, True),
    0x06: ("blez", "rs_target", CAT_BRANCH, True),
    0x07: ("bgtz", "rs_target", CAT_BRANCH, True),
    0x08: ("addi", "rt_rs_simm", CAT_COMPUTE_IMM, True),
    0x09: ("addiu", "rt_rs_simm", CAT_COMPUTE_IMM, True),
    0x0A: ("slti", "rt_rs_simm", CAT_COMPUTE_IMM, True),
    0x0B: ("sltiu", "rt_rs_simm", CAT_COMPUTE_IMM, True),
    0x0C: ("andi", "rt_rs_uimm", CAT_COMPUTE_IMM, True),
    0x0D: ("ori", "rt_rs_uimm", CAT_COMPUTE_IMM, True),
    0x0E: ("xori", "rt_rs_uimm", CAT_COMPUTE_IMM, True),
    0x0F: ("lui", "rt_imm", CAT_COMPUTE_IMM, True),
    0x10: ("cop0", "", CAT_COP0, True),
    0x11: ("cop1", "", CAT_FPU, True),
    0x12: ("cop2", "", CAT_DSP_COP2, True),
    0x13: ("cop1x", "", CAT_RESERVED, False),
    0x14: ("beql", "rs_rt_target", CAT_BRANCH_LIKELY, True),
    0x15: ("bnel", "rs_rt_target", CAT_BRANCH_LIKELY, True),
    0x16: ("blezl", "rs_target", CAT_BRANCH_LIKELY, True),
    0x17: ("bgtzl", "rs_target", CAT_BRANCH_LIKELY, True),
    0x18: ("daddi", "rt_rs_simm", CAT_RESERVED64, False),
    0x19: ("daddiu", "rt_rs_simm", CAT_RESERVED64, False),
    0x1A: ("ldl", "rt_off_rs", CAT_RESERVED64, False),
    0x1B: ("ldr", "rt_off_rs", CAT_RESERVED64, False),
    0x1C: ("special2", "", CAT_COMPUTE, True),
    0x1D: ("jalx", "", CAT_RESERVED, False),
    0x1E: ("mips16e", "", CAT_RESERVED, False),
    0x1F: ("special3", "", CAT_COMPUTE, True),
    0x20: ("lb", "rt_off_rs", CAT_LOAD, True),
    0x21: ("lh", "rt_off_rs", CAT_LOAD, True),
    0x22: ("lwl", "rt_off_rs", CAT_LOAD, True),
    0x23: ("lw", "rt_off_rs", CAT_LOAD, True),
    0x24: ("lbu", "rt_off_rs", CAT_LOAD, True),
    0x25: ("lhu", "rt_off_rs", CAT_LOAD, True),
    0x26: ("lwr", "rt_off_rs", CAT_LOAD, True),
    0x27: ("lwu", "rt_off_rs", CAT_RESERVED64, False),
    0x28: ("sb", "rt_off_rs", CAT_STORE, True),
    0x29: ("sh", "rt_off_rs", CAT_STORE, True),
    0x2A: ("swl", "rt_off_rs", CAT_STORE, True),
    0x2B: ("sw", "rt_off_rs", CAT_STORE, True),
    0x2C: ("sdl", "rt_off_rs", CAT_RESERVED64, False),
    0x2D: ("sdr", "rt_off_rs", CAT_RESERVED64, False),
    0x2E: ("swr", "rt_off_rs", CAT_STORE, True),
    0x2F: ("cache", "rt_off_rs", CAT_SYSTEM, True),
    0x30: ("ll", "rt_off_rs", CAT_LOAD, True),
    0x31: ("lwc1", "ft_off_rs", CAT_FPU, True),
    0x32: ("lwc2", "rt_off_rs", CAT_DSP_COP2, True),
    0x33: ("pref", "rt_off_rs", CAT_SYSTEM, True),
    0x34: ("lld", "rt_off_rs", CAT_RESERVED64, False),
    0x35: ("ldc1", "ft_off_rs", CAT_FPU, True),
    0x36: ("ld", "rt_off_rs", CAT_RESERVED64, False),
    0x37: ("ldc2", "rt_off_rs", CAT_RESERVED64, False),
    0x38: ("sc", "rt_off_rs", CAT_STORE, True),
    0x39: ("swc1", "ft_off_rs", CAT_FPU, True),
    0x3A: ("swc2", "rt_off_rs", CAT_DSP_COP2, True),
    0x3B: ("swc2", "rt_off_rs", CAT_DSP_COP2, True),
    0x3C: ("scd", "rt_off_rs", CAT_RESERVED64, False),
    0x3D: ("sdc1", "ft_off_rs", CAT_FPU, True),
    0x3E: ("sd", "rt_off_rs", CAT_RESERVED64, False),
    0x3F: ("sdc2", "rt_off_rs", CAT_RESERVED64, False),
}

_BSHFL = {0x02: "wsbh", 0x10: "seb", 0x18: "seh"}

_FPU_FUNCT = {
    0x00: "add", 0x01: "sub", 0x02: "mul", 0x03: "div", 0x04: "sqrt",
    0x05: "abs", 0x06: "mov", 0x07: "neg", 0x08: "round.l", 0x09: "trunc.l",
    0x0A: "ceil.l", 0x0B: "floor.l", 0x0C: "round.w", 0x0D: "trunc.w",
    0x0E: "ceil.w", 0x0F: "floor.w", 0x20: "cvt.s", 0x21: "cvt.d", 0x22: "cvt.w",
    0x23: "cvt.l",
}
_FPU_FMT = {16: "s", 17: "d", 20: "w", 21: "l"}

_FPU_FMT = {16: "s", 17: "d", 20: "w", 21: "l"}


def _decode_cop0(word: int, address: int) -> Insn:
    rs, rt, rd, _, funct, _imm = fields(word)[1:]
    if funct == 0x18 and rs == 0x10:  # eret
        return Insn(address, word, "eret", "", CAT_SYSTEM, None, False, True)
    if rs == 0x10 and funct in (0x01, 0x02, 0x06, 0x08):
        name = {0x01: "tlbr", 0x02: "tlbwi", 0x06: "tlbwr", 0x08: "tlbp"}[funct]
        return Insn(address, word, name, "", CAT_SYSTEM, None, False, True)
    if rs == 0x10 and funct == 0x20:
        return Insn(address, word, "wait", "", CAT_SYSTEM, None, False, True)
    move = {0x00: "mfc0", 0x04: "mtc0", 0x01: "dmfc0", 0x05: "dmtc0"}.get(funct)
    if move:
        known = funct in (0x00, 0x04)
        return Insn(
            address, word, move, f"{_r(rt)}, ${rd}", CAT_COP0, None, False, known
        )
    return Insn(address, word, "cop0", f"0x{word:08X}", CAT_RESERVED, None, False, False)


def _decode_cop1(word: int, address: int) -> Insn:
    rs, _rt, _rd = fields(word)[1:4]
    funct = word & 0x3F
    if rs == 0x08:  # BC1
        cond = {0: "bc1f", 1: "bc1t", 2: "bc1fl", 3: "bc1tl"}.get((word >> 16) & 0x3)
        if cond:
            target = branch_target(address, word & 0xFFFF)
            return Insn(address, word, cond, f"0x{target:08X}", CAT_BRANCH,
                        target, False, True)
    if rs in _FPU_FMT:
        fmt = _FPU_FMT[rs]
        if funct in (0x11, 0x01):
            cc = (word >> 8) & 0x7
            rt = (word >> 16) & 0x1F
            return Insn(address, word, f"mov{'t' if funct == 0x01 else 'f'}.{fmt}",
                        f"$f{rt}, $f{rt}, cc{cc}", CAT_FPU, None, False, True)
        name = _FPU_FUNCT.get(funct)
        if name:
            fd, fs, ft = (word >> 6) & 0x1F, (word >> 11) & 0x1F, (word >> 16) & 0x1F
            if name.startswith("c."):
                return Insn(address, word, name, f"{fmt}, $f{fs}, $f{ft}",
                            CAT_FPU, None, False, True)
            if name.startswith("cvt"):
                return Insn(address, word, name, f"$f{fd}, $f{fs}", CAT_FPU, None,
                            False, True)
            return Insn(address, word, f"{name}.{fmt}", f"$f{fd}, $f{fs}, $f{ft}",
                        CAT_FPU, None, False, True)
    return Insn(address, word, "cop1", f"0x{word:08X}", CAT_RESERVED, None, False, False)


def decode(word: int, address: int) -> Insn:
    """Decode one 32-bit little-endian-ordered MIPS32 word at ``address``."""
    word &= 0xFFFFFFFF
    if word == 0:
        return Insn(address, 0, "nop", "", CAT_NOP, None, False, True)
    op = (word >> 26) & 0x3F
    rs = (word >> 21) & 0x1F
    rt = (word >> 16) & 0x1F
    rd = (word >> 11) & 0x1F
    sa = (word >> 6) & 0x1F
    funct = word & 0x3F
    imm = word & 0xFFFF

    if op == 0x00:  # SPECIAL
        entry = _SPECIAL.get(funct)
        if entry is None:
            return Insn(address, word, "special", f"0x{funct:02X}", CAT_RESERVED,
                        None, False, False)
        name, fmt, cat, known = entry
        if funct == 0x02 and rs == 0x01:  # rotr
            return Insn(address, word, "rotr", f"{_r(rd)}, {_r(rt)}, {sa}", cat,
                        None, False, known)
        if funct == 0x06 and rs == 0x01:  # rotrv
            return Insn(address, word, "rotrv", f"{_r(rd)}, {_r(rt)}, {_r(rs)}", cat,
                        None, False, known)
        if fmt == "d_rt_sa":
            return Insn(address, word, name, f"{_r(rd)}, {_r(rt)}, {sa}", cat, None,
                        False, known)
        if fmt == "d_rt_rs":
            return Insn(address, word, name, f"{_r(rd)}, {_r(rt)}, {_r(rs)}", cat, None,
                        False, known)
        if fmt == "d_rs_rt":
            return Insn(address, word, name, f"{_r(rd)}, {_r(rs)}, {_r(rt)}", cat, None,
                        False, known)
        if fmt == "rs_rt":
            return Insn(address, word, name, f"{_r(rs)}, {_r(rt)}", cat, None, False,
                        known)
        if fmt == "rs":
            return Insn(address, word, name, _r(rs), cat, None, False, known)
        if fmt == "d":
            return Insn(address, word, name, _r(rd), cat, None, False, known)
        if fmt == "d_rs":
            return Insn(address, word, name,
                        f"{_r(rd)}, {_r(rs)}" if rd else _r(rs), cat, None, False, known)
        if fmt in ("code", "sync"):
            return Insn(address, word, name, f"0x{(word >> 6) & 0xFFFFF:X}"
                        if fmt == "code" else "", cat, None, False, known)
        if fmt == "rs_rt_code":
            return Insn(address, word, name, f"{_r(rs)}, {_r(rt)}, 0x{(word >> 6) & 0x3FF:X}",
                        cat, None, False, known)
        return Insn(address, word, name, "", cat, None, False, known)

    if op == 0x01:  # REGIMM
        entry = _REGIMM.get(rt)
        if entry is None:
            return Insn(address, word, "regimm", f"rt={rt}", CAT_RESERVED, None, False,
                        False)
        name, fmt, cat, known = entry
        if fmt == "rs_target":
            target = branch_target(address, imm)
            return Insn(address, word, name, f"{_r(rs)}, 0x{target:08X}", cat, target,
                        False, known)
        if fmt == "rs_imm":
            return Insn(address, word, name, f"{_r(rs)}, {signed_imm(imm)}", cat, None,
                        False, known)
        return Insn(address, word, name, "", cat, None, False, known)

    if op in (0x02, 0x03):
        target = jump_target(address, word & 0x3FFFFFF)
        return Insn(address, word, "j" if op == 0x02 else "jal", f"0x{target:08X}",
                    CAT_JUMP, target, False, True)

    if op in (0x04, 0x05, 0x14, 0x15):
        entry = _OPCODE[op]
        target = branch_target(address, imm)
        return Insn(address, word, entry[0],
                    f"{_r(rs)}, {_r(rt)}, 0x{target:08X}", entry[2], target, False, True)

    if op in (0x06, 0x07, 0x16, 0x17):
        entry = _OPCODE[op]
        target = branch_target(address, imm)
        return Insn(address, word, entry[0], f"{_r(rs)}, 0x{target:08X}", entry[2],
                    target, False, True)

    if op in (0x08, 0x09, 0x0A, 0x0B, 0x18, 0x19):
        entry = _OPCODE[op]
        return Insn(address, word, entry[0],
                    f"{_r(rt)}, {_r(rs)}, {signed_imm(imm)}", entry[2], None, False,
                    entry[3])

    if op in (0x0C, 0x0D, 0x0E):
        entry = _OPCODE[op]
        return Insn(address, word, entry[0], f"{_r(rt)}, {_r(rs)}, 0x{imm:04X}",
                    entry[2], None, False, entry[3])

    if op == 0x0F:
        return Insn(address, word, "lui", f"{_r(rt)}, 0x{imm:04X}", CAT_COMPUTE_IMM,
                    None, False, True)

    if op == 0x10:
        return _decode_cop0(word, address)
    if op == 0x11:
        return _decode_cop1(word, address)

    if op == 0x1C:  # SPECIAL2
        entry = _SPECIAL2.get(funct)
        if entry is None:
            return Insn(address, word, "special2", f"0x{funct:02X}", CAT_RESERVED,
                        None, False, False)
        name, fmt, cat, known = entry
        if fmt == "d_rs_rt":
            return Insn(address, word, name, f"{_r(rd)}, {_r(rs)}, {_r(rt)}", cat, None,
                        False, known)
        if fmt == "d_rs":
            return Insn(address, word, name, f"{_r(rd)}, {_r(rs)}", cat, None, False,
                        known)
        if fmt == "rs_rt":
            return Insn(address, word, name, f"{_r(rs)}, {_r(rt)}", cat, None, False,
                        known)
        return Insn(address, word, name, "", cat, None, False, known)

    if op == 0x1F:  # SPECIAL3
        entry = _SPECIAL3.get(funct)
        if entry is None:
            return Insn(address, word, "special3", f"0x{funct:02X}", CAT_RESERVED,
                        None, False, False)
        name, fmt, cat, known = entry
        if fmt == "bshfl":
            name = _BSHFL.get(sa)
            if name is None:
                return Insn(address, word, "bshfl", f"sa={sa}", CAT_RESERVED, None,
                            False, False)
            return Insn(address, word, name, f"{_r(rd)}, {_r(rt)}", cat, None, False,
                        known)
        if fmt == "ext_ins":
            pos = (word >> 6) & 0x1F
            size = ((word >> 11) & 0x1F) + 1
            return Insn(address, word, name,
                        f"{_r(rt)}, {_r(rs)}, {pos}, {size}", cat, None, False, known)
        if fmt == "rt_rd":
            return Insn(address, word, name, f"{_r(rt)}, ${rd}", cat, None, False, known)
        return Insn(address, word, name, "", cat, None, False, known)

    if op in (0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2C, 0x30, 0x34,
              0x36, 0x32, 0x37):
        entry = _OPCODE[op]
        return Insn(address, word, entry[0],
                    f"{_r(rt)}, {signed_imm(imm)}({_r(rs)})", entry[2], None, False,
                    entry[3])

    if op in (0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x38, 0x3C, 0x3A, 0x3B,
              0x3E, 0x3F):
        entry = _OPCODE[op]
        return Insn(address, word, entry[0],
                    f"{_r(rt)}, {signed_imm(imm)}({_r(rs)})", entry[2], None, False,
                    entry[3])

    if op == 0x2F:  # cache
        return Insn(address, word, "cache",
                    f"0x{rt:X}, {signed_imm(imm)}({_r(rs)})", CAT_SYSTEM, None, False,
                    True)
    if op == 0x33:  # pref
        return Insn(address, word, "pref",
                    f"0x{rt:X}, {signed_imm(imm)}({_r(rs)})", CAT_SYSTEM, None, False,
                    True)

    if op in (0x31, 0x39, 0x35, 0x3D):  # FPU load/store (fmt field in rt)
        entry = _OPCODE[op]
        return Insn(address, word, entry[0],
                    f"$f{rt}, {signed_imm(imm)}({_r(rs)})", entry[2], None, False,
                    entry[3])

    entry = _OPCODE.get(op)
    if entry is None:
        return Insn(address, word, "unknown", f"op=0x{op:02X}", CAT_RESERVED, None,
                    False, False)
    return Insn(address, word, entry[0], f"0x{word:08X}", entry[2], None, False,
                entry[3])


# --------------------------------------------------------------------------- #
# Fast classification (census path)
# --------------------------------------------------------------------------- #


def classify(word: int, address: int = 0) -> tuple[str, str, int | None, bool]:
    """Return ``(mnemonic, category, target, known)`` without formatting operands.

    This mirrors :func:`decode` case for case; :func:`selftest` cross-checks the
    two over vectors and over a deterministic sample of the encoding space.
    """
    word &= 0xFFFFFFFF
    if word == 0:
        return "nop", CAT_NOP, None, True
    op = word >> 26
    rs = (word >> 21) & 0x1F
    rt = (word >> 16) & 0x1F
    sa = (word >> 6) & 0x1F
    funct = word & 0x3F

    if op == 0:
        if funct in _SPECIAL:
            name, _fmt, cat, known = _SPECIAL[funct]
            if funct == 0x02 and rs == 1:
                return "rotr", cat, None, known
            if funct == 0x06 and rs == 1:
                return "rotrv", cat, None, known
            return name, cat, None, known
        return "special", CAT_RESERVED, None, False
    if op == 1:
        entry = _REGIMM.get(rt)
        if entry is None:
            return "regimm", CAT_RESERVED, None, False
        name, fmt, cat, known = entry
        target = branch_target(address, word & 0xFFFF) if fmt == "rs_target" else None
        return name, cat, target, known
    if op == 2:
        return "j", CAT_JUMP, jump_target(address, word & 0x3FFFFFF), True
    if op == 3:
        return "jal", CAT_JUMP, jump_target(address, word & 0x3FFFFFF), True
    if op in (4, 5, 20, 21):
        return (_OPCODE[op][0], _OPCODE[op][2],
                branch_target(address, word & 0xFFFF), True)
    if op in (6, 7, 22, 23):
        return (_OPCODE[op][0], _OPCODE[op][2],
                branch_target(address, word & 0xFFFF), True)
    if op in (8, 9, 10, 11, 12, 13, 14, 15):
        return _OPCODE[op][0], _OPCODE[op][2], None, True
    if op == 16:
        if funct == 0x18 and rs == 0x10:
            return "eret", CAT_SYSTEM, None, True
        if funct in (0x01, 0x02, 0x06, 0x08) and rs == 0x10:
            return {0x01: "tlbr", 0x02: "tlbwi", 0x06: "tlbwr", 0x08: "tlbp"}[funct], \
                CAT_SYSTEM, None, True
        if funct == 0x20 and rs == 0x10:
            return "wait", CAT_SYSTEM, None, True
        if funct in (0x00, 0x04):
            return ("mfc0" if funct == 0 else "mtc0"), CAT_COP0, None, True
        if funct in (0x01, 0x05):
            return ("dmfc0" if funct == 0x01 else "dmtc0"), CAT_COP0, None, False
        return "cop0", CAT_RESERVED, None, False
    if op == 17:
        if rs == 0x08:
            cond = {0: "bc1f", 1: "bc1t", 2: "bc1fl", 3: "bc1tl"}.get((word >> 16) & 3)
            if cond:
                return cond, CAT_BRANCH, branch_target(address, word & 0xFFFF), True
        if rs in _FPU_FMT:
            fmt = _FPU_FMT[rs]
            if funct in (0x01, 0x11):
                return f"mov{'t' if funct == 1 else 'f'}.{fmt}", CAT_FPU, None, True
            name = _FPU_FUNCT.get(funct)
            if name:
                return (name if name.startswith("c.") or name.startswith("cvt")
                        else f"{name}.{fmt}"), CAT_FPU, None, True
        return "cop1", CAT_RESERVED, None, False
    if op == 0x1C:
        entry = _SPECIAL2.get(funct)
        return (entry[0], entry[2], None, entry[3]) if entry else (
            "special2", CAT_RESERVED, None, False)
    if op == 0x1F:
        entry = _SPECIAL3.get(funct)
        if entry is None:
            return "special3", CAT_RESERVED, None, False
        if entry[1] == "bshfl":
            name = _BSHFL.get(sa)
            if name is None:
                return "bshfl", CAT_RESERVED, None, False
            return name, CAT_COMPUTE, None, True
        return entry[0], entry[2], None, entry[3]
    if op == 0x31 or op == 0x39 or op == 0x35 or op == 0x3D:
        entry = _OPCODE[op]
        return entry[0], entry[2], None, entry[3]
    entry = _OPCODE.get(op)
    if entry is None:
        return "unknown", CAT_RESERVED, None, False
    return entry[0], entry[2], None, entry[3]


# --------------------------------------------------------------------------- #
# Function-boundary heuristics
# --------------------------------------------------------------------------- #

#: Frame sizes that C compilers emit for a MIPS o32 prologue, as signed
#: immediates of ``addiu $sp, $sp, -N`` (N in 8..512 bytes keeps every plausible
#: frame; the value only needs to be negative, aligned and non-trivial).
PROLOGUE_MAX_FRAME = 2048


def is_prologue(word: int) -> bool:
    """True for ``addiu $sp, $sp, -N`` with a plausible negative frame size."""
    if (word >> 26) != 0x09:
        return False
    if ((word >> 21) & 0x1F) != SP or ((word >> 16) & 0x1F) != SP:
        return False
    imm = word & 0xFFFF
    return 0x8000 <= imm <= 0xFFFF - 8 and (0x10000 - imm) <= PROLOGUE_MAX_FRAME


def is_epilogue(word: int) -> bool:
    """True for ``addiu $sp, $sp, +N`` (frame teardown)."""
    if (word >> 26) != 0x09:
        return False
    if ((word >> 21) & 0x1F) != SP or ((word >> 16) & 0x1F) != SP:
        return False
    imm = word & 0xFFFF
    return 0 < imm <= PROLOGUE_MAX_FRAME


def is_return(word: int) -> bool:
    """True for ``jr $ra`` and ``jr.hb $ra``.

    The full encoding is fixed: SPECIAL (op 0), rs 31, rt 0, rd 0, sa in {0, 16},
    funct 8.  Every free field must be zero, otherwise the instruction is
    something else entirely (``mtlo``, ``sll``, ...) that merely shares the low
    bits -- which is why the chance rate is 1 in ~4.3e9.
    """
    if word & 0x03E0003F != 0x03E00008:
        return False
    if (word >> 16) & 0x1F or (word >> 11) & 0x1F:
        return False
    return ((word >> 6) & 0x1F) in (0, 0x10)


def is_nop(word: int) -> bool:
    return word == 0


def stack_frame_size(word: int) -> int | None:
    """Signed frame size of a ``addiu $sp, $sp, imm`` word, else ``None``."""
    if (word >> 26) != 0x09:
        return None
    if ((word >> 21) & 0x1F) != SP or ((word >> 16) & 0x1F) != SP:
        return None
    return signed_imm(word & 0xFFFF)


# --------------------------------------------------------------------------- #
# Self-test vectors
# --------------------------------------------------------------------------- #

#: Hand-assembled MIPS32 words with their expected mnemonic and category.  Each
#: encoding was built field by field from the ISA definition (op/rs/rt/rd/sa/
#: funct/imm) -- see the comment beside each entry -- so the vectors are
#: independent of the decoder under test.
SELFTEST_VECTORS: tuple[tuple[int, str, str], ...] = (
    (0x00000000, "nop", CAT_NOP),                    # all-zero word
    (0x012A4020, "add", CAT_COMPUTE),                # add $t0,$t1,$t2
    (0x27BDFFE0, "addiu", CAT_COMPUTE_IMM),          # addiu $sp,$sp,-32
    (0x27BD0020, "addiu", CAT_COMPUTE_IMM),          # addiu $sp,$sp,32
    (0x8FBF001C, "lw", CAT_LOAD),                    # lw $ra,28($sp)
    (0xAFBF001C, "sw", CAT_STORE),                   # sw $ra,28($sp)
    (0x03E00008, "jr", CAT_JUMP_REG),                # jr $ra
    (0x0000000C, "syscall", CAT_SYSTEM),             # syscall
    (0x42000018, "eret", CAT_SYSTEM),                # eret
    (0x40086000, "mfc0", CAT_COP0),                  # mfc0 $t0,$12
    (0x3C081000, "lui", CAT_COMPUTE_IMM),            # lui $t0,0x1000
    (0x1108FFFF, "beq", CAT_BRANCH),                 # beq $t0,$t0,-1
    (0x0C100000, "jal", CAT_JUMP),                   # jal 0x80400000
    (0x712A4002, "mul", CAT_COMPUTE),                # mul $t0,$t1,$t2
    (0x8C880000, "lw", CAT_LOAD),                    # lw $t0,0($a0)
    (0xAC880004, "sw", CAT_STORE),                   # sw $t0,4($a0)
    (0x2C88000A, "sltiu", CAT_COMPUTE_IMM),          # sltiu $t0,$a0,10
    (0x34081234, "ori", CAT_COMPUTE_IMM),            # ori $t0,$zero,0x1234
    (0x20090001, "addi", CAT_COMPUTE_IMM),           # addi $t1,$zero,1
    (0x0109001A, "div", CAT_COMPUTE),                # div $t0,$t1
    (0x012A0004, "sllv", CAT_COMPUTE),               # sllv $zero,$t2,$t1
    (0x00084080, "sll", CAT_COMPUTE),                # sll $t0,$t0,2
    (0x0000000D, "break", CAT_SYSTEM),               # break
)


def selftest() -> dict[str, object]:
    """Exercise the decoder on known encodings and return a result record.

    Returns a dict with ``ok`` (all checks passed), per-vector detail, the
    decode/classify cross-check counts and the awkward-case checks that the
    higher-level scans rely on.
    """
    failures: list[str] = []
    rows: list[dict[str, object]] = []
    for word, mnemonic, category in SELFTEST_VECTORS:
        insn = decode(word, 0x80000000)
        cls = classify(word, 0x80000000)
        rows.append(
            {
                "word": f"0x{word:08X}",
                "expected_mnemonic": mnemonic,
                "observed_mnemonic": insn.mnemonic,
                "expected_category": category,
                "observed_category": insn.category,
                "text": insn.text,
            }
        )
        if insn.mnemonic != mnemonic:
            failures.append(f"vector 0x{word:08X}: expected {mnemonic}, got {insn.mnemonic}")
        if insn.category != category:
            failures.append(
                f"vector 0x{word:08X}: expected category {category}, got {insn.category}"
            )
        if cls[0] != insn.mnemonic:
            failures.append(
                f"vector 0x{word:08X}: classify says {cls[0]}, decode says {insn.mnemonic}"
            )

    # Branch/jump arithmetic.
    if branch_target(0x80010000, 0xFFFF) != 0x80010000:
        failures.append("branch_target(backward -1 word) != PC")
    if branch_target(0x80010000, 0x0001) != 0x80010008:
        failures.append("branch_target(+1 word) != PC+8")
    if jump_target(0x80010000, 0x100000) != 0x80400000:
        failures.append("jump_target does not splice the PC high nibble")
    if decode(0x1108FFFF, 0x80010000).target != 0x80010000:
        failures.append("decoded beq target != self-loop address")

    # Prologue / epilogue / return heuristics.
    if not is_prologue(0x27BDFFE0):
        failures.append("addiu sp,sp,-32 not detected as a prologue")
    if is_prologue(0x27BD0020):
        failures.append("addiu sp,sp,+32 wrongly detected as a prologue")
    if not is_epilogue(0x27BD0020):
        failures.append("addiu sp,sp,+32 not detected as an epilogue")
    if not is_return(0x03E00008):
        failures.append("jr $ra not detected as a return")

    # Decode/classify agreement over a deterministic slice of the encoding space.
    rng = random.Random(0x5EED05)
    sample = 4096
    mismatches = 0
    for _ in range(sample):
        word = rng.getrandbits(32)
        if decode(word, 0x80000000).mnemonic != classify(word, 0x80000000)[0]:
            mismatches += 1
    if mismatches:
        failures.append(f"{mismatches}/{sample} decode/classify mnemonic mismatches")

    return {
        "ok": not failures,
        "vectors": len(SELFTEST_VECTORS),
        "vectors_passed": sum(
            1 for row in rows
            if row["expected_mnemonic"] == row["observed_mnemonic"]
            and row["expected_category"] == row["observed_category"]
        ),
        "cross_check_words": sample,
        "cross_check_mismatches": mismatches,
        "branch_target_checks": 4,
        "heuristic_checks": 4,
        "failures": failures,
        "rows": rows,
    }


# --------------------------------------------------------------------------- #
# Chance-rate profile
# --------------------------------------------------------------------------- #


def chance_profile(samples: int = 100_000, seed: int = 0x0FF1CE, window: int = 0x100) -> dict[str, float]:
    """Measure what each code anchor scores on *random* words.

    Every anchor in :mod:`thdpl.disasm` is a rate comparison against random
    data, so the random rates must come from the decoder itself rather than from
    an assumption.  The sample is deterministic, so the profile is reproducible.

    Rates returned (all per-word unless noted):

    ``illegal_frac``      words with no MIPS32/MIPS32r2 encoding at all
    ``mips64_frac``       encodings that exist only on 64-bit MIPS III/IV (a
                          32-bit core cannot execute them -- an ISA-mismatch signal)
    ``branch_local_frac`` branches whose target is within +-``window`` bytes of
                          the branch itself (per branch)
    ``prologue_frac``     ``addiu $sp,$sp,-N`` words
    ``return_frac``       ``jr $ra`` words
    ``nop_frac``          zero words
    """
    rng = random.Random(seed)
    illegal = mips64 = branches = local = prologues = returns = nops = 0
    base = 0x80000000
    for _ in range(samples):
        word = rng.getrandbits(32)
        address = base + 0x100000  # far enough from the 32-bit wrap
        _mnemonic, category, target, known = classify(word, address)
        if word == 0:
            nops += 1
        if category is CAT_RESERVED64:
            mips64 += 1
        elif not known:
            illegal += 1
        if category in (CAT_BRANCH, CAT_BRANCH_LIKELY, CAT_JUMP):
            branches += 1
            if target is not None and -window <= target - address <= window:
                local += 1
        if is_prologue(word):
            prologues += 1
        elif is_return(word):
            returns += 1
    total = max(1, samples)
    # Analytic rates for the two rare anchors (a 100k sample cannot resolve a
    # 1e-12 event, so the closed form is reported alongside the measurement).
    #   prologue: op=0x09 (1/64) * rs=rt=29 (1/1024) * frame in [8,2048] (2041/65536)
    prologue_frac_analytic = (1 / 64) * (1 / 1024) * (2041 / 65536)
    #   return:   op=0 (1/64) * rs=31 (1/32) * rt=rd=sa=0 (1/32768) * funct=8 (1/64)
    return_frac_analytic = (1 / 64) * (1 / 32) * (1 / 32768) * (1 / 64)
    return {
        "samples": float(samples),
        "window_bytes": float(window),
        "illegal_frac": illegal / total,
        "mips64_frac": mips64 / total,
        "branch_local_frac": local / max(1, branches),
        "branches_per_word": branches / total,
        "prologue_frac": prologues / total,
        "prologue_frac_analytic": prologue_frac_analytic,
        "return_frac": returns / total,
        "return_frac_analytic": return_frac_analytic,
        "nop_frac": nops / total,
    }


__all__ = [
    "REG_NAMES",
    "Insn",
    "decode",
    "classify",
    "fields",
    "signed_imm",
    "branch_target",
    "jump_target",
    "target_in_range",
    "is_prologue",
    "is_epilogue",
    "is_return",
    "is_nop",
    "stack_frame_size",
    "selftest",
    "SELFTEST_VECTORS",
    "chance_profile",
]
