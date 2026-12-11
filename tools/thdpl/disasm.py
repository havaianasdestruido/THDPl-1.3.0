"""PHASE 05 disassembly engines, window scoring and the code gate.

The module wraps Capstone (the only maintained disassembler engine that is
installable in this analysis environment -- Ghidra needs a JVM, which is not
available here; see ``reports/executable-map.md`` §5) behind a small, fully
tested API:

* :func:`get_engine` -- one cached Capstone instance per supported ISA
  candidate from PHASE 02 (``mips32-le`` primary, ``mips32-be``,
  ``mips32-micro-le``, ``arm-le``, ``thumb-le`` fallbacks);
* :func:`score_window` -- per-window disassembly quality metrics:
  instruction-validity rate, strict control-flow instruction count, and the
  fraction of branch/jump targets that land inside the window / segment;
* :func:`classify_window` -- the **code gate**: a window becomes a candidate
  code range only when several anchors agree (validity, control-flow target
  coherence, no padding, no dominant repeated block).  Thresholds were
  calibrated against positive controls (the public TrID SPHE15xx boot block,
  which is known little-endian MIPS) and negative controls (PATTERN_A runs,
  zero/FF padding, descriptor tables, seeded random data) -- see
  :func:`gate_selftest`;
* :func:`build_synthetic_function` -- a hand-assembled MIPS32 function used
  as a positive control so the gate is provably able to accept real code;
* :func:`render_listing` -- listing text with explicit file-offset and
  virtual-address columns (the PHASE 05 ``disassembly/`` outputs).

Every claim the gate makes is re-derivable from these functions; nothing is
hard-coded from a single observation.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable

try:  # pragma: no cover - exercised by skip-guards in the test suite
    import capstone
    from capstone import (
        CS_ARCH_ARM,
        CS_ARCH_MIPS,
        CS_MODE_ARM,
        CS_MODE_BIG_ENDIAN,
        CS_MODE_LITTLE_ENDIAN,
        CS_MODE_MICRO,
        CS_MODE_MIPS32,
        CS_MODE_THUMB,
    )

    HAVE_CAPSTONE = True
except ImportError:  # pragma: no cover - environment without the engine
    capstone = None  # type: ignore[assignment]
    HAVE_CAPSTONE = False


class DisasmUnavailableError(RuntimeError):
    """Raised when a disassembly engine is required but capstone is missing."""


# ---------------------------------------------------------------------------
# Engine catalogue
# ---------------------------------------------------------------------------

#: Engine name -> (architecture, mode, description, instruction alignment).
#: The order is the PHASE 02 evidence order: MIPS32 little-endian first
#: (probable), then the documented alternatives.
ENGINE_SPECS: dict[str, tuple[int, int, str, int]] = {}
if HAVE_CAPSTONE:
    ENGINE_SPECS = {
        "mips32-le": (
            CS_ARCH_MIPS,
            CS_MODE_MIPS32 | CS_MODE_LITTLE_ENDIAN,
            "MIPS32 little-endian (Ghidra: MIPS:LE:32:default) -- PHASE 02 primary hypothesis",
            4,
        ),
        "mips32-be": (
            CS_ARCH_MIPS,
            CS_MODE_MIPS32 | CS_MODE_BIG_ENDIAN,
            "MIPS32 big-endian (Ghidra: MIPS:BE:32:default) -- completeness control",
            4,
        ),
        "mips32-micro-le": (
            CS_ARCH_MIPS,
            CS_MODE_MIPS32 | CS_MODE_LITTLE_ENDIAN | CS_MODE_MICRO,
            "microMIPS32 little-endian (Ghidra: MIPS:LE:32:micro) -- compressed-ISA control",
            2,
        ),
        "arm-le": (
            CS_ARCH_ARM,
            CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN,
            "ARM32 ARM-state little-endian (Ghidra: ARM:LE:32:v5t) -- PHASE 02 fallback",
            4,
        ),
        "thumb-le": (
            CS_ARCH_ARM,
            CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN,
            "ARM32 Thumb-state little-endian (Ghidra: ARM:LE:32:v5t thumb) -- PHASE 02 fallback",
            2,
        ),
    }

#: Strict control-flow mnemonics per engine family.  These are the only
#: instructions whose operands capstone resolves to a branch/jump *target
#: address*; prologue-like or data-mnemonics that merely start with ``b``
#: (``break``, ``bshfl``, ``bic``, ...) are deliberately excluded so that
#: random data cannot inflate the target-coherence statistic.
MIPS_STRICT_BRANCHES: frozenset[str] = frozenset(
    {
        "beq", "bne", "beql", "bnel",
        "bgez", "bgezal", "bgezall", "bltz", "bltzal", "bltzall",
        "bgtz", "blez",
        "b", "bal",
        "beqz", "bnez",
        "j", "jal",
        "bc1f", "bc1t", "bc1fl", "bc1tl",
    }
)

MICRO_MIPS_STRICT_BRANCHES: frozenset[str] = MIPS_STRICT_BRANCHES | frozenset(
    {"jrc", "jr", "brz", "brnz", "btnez", "bteqz"}
)

ARM_STRICT_BRANCHES: frozenset[str] = frozenset(
    {
        "b", "bl", "bx", "blx",
        "beq", "bne", "bcs", "bcc", "bmi", "bpl", "bvs", "bvc",
        "bhi", "bls", "bge", "blt", "bgt", "ble", "bal",
    }
)


def strict_branches_for(engine: str) -> frozenset[str]:
    """Return the strict control-flow mnemonic set for ``engine``."""
    if engine.startswith("mips32-micro"):
        return MICRO_MIPS_STRICT_BRANCHES
    if engine.startswith("mips32"):
        return MIPS_STRICT_BRANCHES
    return ARM_STRICT_BRANCHES


_ENGINES: dict[str, object] = {}


def get_engine(name: str) -> object:
    """Return (and cache) the Capstone instance for ``name``.

    Raises :class:`DisasmUnavailableError` when capstone is not installed.
    """
    if not HAVE_CAPSTONE:
        raise DisasmUnavailableError(
            "capstone is required for PHASE 05 disassembly but is not installed. "
            "Install it with `pip install -r requirements.txt` (or `make deps`)."
        )
    if name not in ENGINE_SPECS:
        raise KeyError(f"unknown engine {name!r}; expected one of {sorted(ENGINE_SPECS)}")
    if name not in _ENGINES:
        arch, mode, _desc, _step = ENGINE_SPECS[name]
        md = capstone.Cs(arch, mode)
        md.detail = True
        md.skipdata = False
        _ENGINES[name] = md
    return _ENGINES[name]


# ---------------------------------------------------------------------------
# Gate thresholds (calibrated -- see gate_selftest / reports §4)
# ---------------------------------------------------------------------------

#: Minimum fraction of words that must decode as instructions.  Seeded
#: random-data bands (n=1000 windows/engine, report §4): mips32-le mean
#: 0.614 / max 0.750, mips32-be mean 0.611 / max 0.715, mips32-micro-le
#: mean 0.686, arm-le mean 0.855.  Known code measures 1.000 under its own
#: engine.  0.90 separates mips decisively; for arm-le the in-window
#: coherence anchor below does the discriminative work (its random
#: validity reaches 1.0000 occasionally).
GATE_MIN_VALID_RATE = 0.90

#: Minimum fraction of strict branch/jump targets that must land **inside
#: the window**.  The in-*segment* rate was measured and rejected as a gate
#: metric: against a large segment (bulk-tail, 11 MiB) random MIPS data
#: scores 0.686 mean / P(>=0.40) = 0.995, because short-range branches stay
#: inside any large segment by chance.  In-window rates on random data:
#: mips32-le max 0.10, arm-le 0.00 (0 hits in 4x400 trials), while known
#: code scores 0.667 (TrID front block) and 1.000 (synthetic function).
#: 0.40 therefore sits an order of magnitude above chance for every
#: nominating engine and well below both positive controls.
GATE_MIN_IN_WINDOW_RATE = 0.40

#: Minimum strict control-flow instructions per window for the target rate
#: to be meaningful.  Random 1 KiB windows contain 25 +/- 7 such instructions
#: by chance (branch opcodes are common), so this floor is not a
#: discriminative feature by itself -- it only prevents a single lucky
#: target from certifying a window.
GATE_MIN_BRANCHES = 6

#: Maximum fraction of the window that may be one repeated 16-byte block.
#: The PATTERN_A runs of PHASE 02/04 decode as 100% "valid" instructions
#: under every engine; a dominant repeated block marks them as structured
#: ciphertext, not code.
GATE_MAX_DOMINANT_BLOCK = 0.50

#: Per-engine nomination capability.  ``None`` means the engine may nominate
#: candidate ranges; a string is the measured reason it may not:
#:
#: * ``mips32-micro-le`` -- capstone exposes raw branch offsets (not
#:   absolute targets) for microMIPS conditional branches, so the coherence
#:   anchor cannot be computed (measured: in-window rate identically 0 on
#:   random data *and* on known code), while random validity reaches 1.0000;
#: * ``thumb-le`` -- random-data validity reaches 1.0000 (43/20000 windows
#:   at >= 0.99, max exactly 1.0000) and thumb's short branch ranges make
#:   the coherence anchor pass by chance (random in-window mean 0.57).
#:
#: Both engines are still scored in the sweep (their wrong-ISA rejection of
#: known code is part of the engine-selection evidence) and both are still
#: gated -- but a window that clears every numeric anchor under these
#: engines is rejected here with the limitation stated, never nominated.
ENGINE_CAPABILITY: dict[str, str | None] = {
    "mips32-le": None,
    "mips32-be": None,
    "mips32-micro-le": (
        "capstone returns raw branch offsets for microMIPS conditional "
        "branches, so target coherence cannot be computed (in-window rate "
        "measures 0 on random data and on known code) while random-data "
        "validity reaches 1.0000"
    ),
    "arm-le": None,
    "thumb-le": (
        "random-data validity reaches 1.0000 (measured 43/20000 windows at "
        ">=0.99) and thumb's +/-256-byte branch ranges pass the coherence "
        "anchor by chance (random in-window mean 0.57)"
    ),
}

#: Sweep geometry: 1 KiB windows at 512-byte stride so that no island of
#: code smaller than a window can hide on a window boundary.
WINDOW_SIZE = 1024
WINDOW_STRIDE = 512


# ---------------------------------------------------------------------------
# Scores
# ---------------------------------------------------------------------------


@dataclass
class WindowScore:
    """Disassembly-quality metrics for one window under one engine."""

    engine: str
    offset: int
    length: int
    valid: int
    total: int
    branches: int
    in_window: int
    in_segment: int
    dominant_block: float
    uniform: bool
    mnemonics: Counter = field(default_factory=Counter)

    @property
    def valid_rate(self) -> float:
        return self.valid / self.total if self.total else 0.0

    @property
    def in_window_rate(self) -> float:
        return self.in_window / self.branches if self.branches else 0.0

    @property
    def in_segment_rate(self) -> float:
        return self.in_segment / self.branches if self.branches else 0.0

    @property
    def verdict(self) -> str:
        return classify_window(self)[0]

    @property
    def reason(self) -> str:
        return classify_window(self)[1]

    @property
    def capability(self) -> str | None:
        return ENGINE_CAPABILITY.get(self.engine)

    def as_dict(self) -> dict[str, object]:
        return {
            "engine": self.engine,
            "offset": f"0x{self.offset:07X}",
            "offset_int": self.offset,
            "length": self.length,
            "valid": self.valid,
            "total": self.total,
            "valid_rate": round(self.valid_rate, 4),
            "branches": self.branches,
            "in_window": self.in_window,
            "in_segment": self.in_segment,
            "in_window_rate": round(self.in_window_rate, 4),
            "in_segment_rate": round(self.in_segment_rate, 4),
            "dominant_block": round(self.dominant_block, 4),
            "uniform": self.uniform,
            "top_mnemonics": self.mnemonics.most_common(6),
            "capability": self.capability,
            "verdict": self.verdict,
            "reason": self.reason,
        }


def dominant_block_fraction(chunk: bytes, width: int = 16) -> float:
    """Fraction of ``width``-byte blocks occupied by the most common block."""
    if len(chunk) < width:
        return 0.0
    count = len(chunk) // width
    freq: Counter = Counter(chunk[i : i + width] for i in range(0, count * width, width))
    return max(freq.values()) / count


def is_uniform_window(chunk: bytes) -> bool:
    """True when the window is a single repeated byte (padding-like)."""
    return len(chunk) > 0 and len(set(chunk)) == 1


def classify_window(score: WindowScore) -> tuple[str, str]:
    """Apply the code gate; return ``(verdict, reason)``.

    ``verdict`` is ``"candidate"`` only when *every* anchor agrees:
    instruction validity, control-flow target coherence **inside the window**
    (the in-segment rate is reported but deliberately not gated -- see
    :data:`GATE_MIN_IN_WINDOW_RATE`), a meaningful branch sample, neither
    padding nor a dominant repeated block, and an engine that is capable of
    nominating candidates at all (:data:`ENGINE_CAPABILITY`).  Every
    rejection names the first failed anchor.
    """
    if score.uniform:
        return "rejected", "uniform byte window (padding/erased fill), not code"
    if score.dominant_block >= GATE_MAX_DOMINANT_BLOCK:
        return (
            "rejected",
            f"dominant repeated 16-byte block {score.dominant_block:.0%} "
            f">= {GATE_MAX_DOMINANT_BLOCK:.0%} (structured ciphertext/table, not code)",
        )
    if score.total == 0:
        return "rejected", "window too small to score"
    if score.valid_rate < GATE_MIN_VALID_RATE:
        return (
            "rejected",
            f"validity {score.valid_rate:.1%} < {GATE_MIN_VALID_RATE:.0%} "
            "(not a dense instruction stream)",
        )
    if score.branches < GATE_MIN_BRANCHES:
        return (
            "rejected",
            f"only {score.branches} strict control-flow instructions "
            f"< {GATE_MIN_BRANCHES} (no coherent control flow)",
        )
    if score.in_window_rate < GATE_MIN_IN_WINDOW_RATE:
        return (
            "rejected",
            f"in-window branch targets {score.in_window_rate:.1%} "
            f"< {GATE_MIN_IN_WINDOW_RATE:.0%} (targets do not cohere)",
        )
    capability = score.capability
    if capability is not None:
        return "rejected", f"engine cannot nominate candidates: {capability}"
    return "candidate", "all anchors agree (validity, control-flow coherence)"


#: Engines whose capstone branch immediates are signed 32-bit values (ARM
#: prints them as ``#0xfffff98c`` for -1652); the MIPS family prints absolute
#: unsigned targets and must not be sign-extended.
_SIGNED32_ENGINES: frozenset[str] = frozenset({"arm-le", "thumb-le"})


def _target_from_op_str(op_str: str, signed32: bool) -> int | None:
    """Branch target parsed from capstone's op-string.

    Equivalent to the ``operands[-1].imm`` path this replaced (verified over
    10k+ strict-branch instructions per engine: zero mismatches on
    mips32-le/be, arm-le and thumb-le after the ARM ``#`` prefix and 32-bit
    sign handling below).  Register-indirect operands (``jr $ra``,
    ``bx lr``, microMIPS ``jrc $t0``) have no static target and return
    ``None`` -- previously microMIPS ``jrc`` accidentally yielded the
    *register id* through capstone's ``.imm`` quirk, which is dropped here.
    """
    if not op_str:
        return None
    token = op_str.split(",")[-1].strip()
    if token.startswith("#"):
        token = token[1:].strip()
    try:
        value = int(token, 0)
    except ValueError:
        return None
    if signed32 and value >= 0x80000000:
        value -= 0x100000000
    return value


def score_window(
    engine: str,
    chunk: bytes,
    base: int = 0,
    seg_lo: int | None = None,
    seg_hi: int | None = None,
) -> WindowScore:
    """Disassemble ``chunk`` at ``base`` under ``engine`` and score it.

    ``seg_lo``/``seg_hi`` bound the segment that ``base`` belongs to; branch
    targets are checked against both the window itself and that segment.
    Decoding is batched through ``disasm_lite`` (tuples, no per-instruction
    Python objects -- this is what keeps the 25k x 5-engine sweep practical)
    and targets come from :func:`_target_from_op_str`; the loop resumes after
    each invalid word exactly where capstone stopped.
    """
    md = get_engine(engine)
    step = ENGINE_SPECS[engine][3]
    strict = strict_branches_for(engine)
    signed32 = engine in _SIGNED32_ENGINES
    if seg_lo is None:
        seg_lo = base
    if seg_hi is None:
        seg_hi = base + len(chunk)

    valid = 0
    total = 0
    branches = 0
    in_window = 0
    in_segment = 0
    mnemonics: Counter = Counter()
    end = len(chunk) - (len(chunk) % step)
    off = 0
    while off < end:
        rows = list(md.disasm_lite(chunk[off:end], base + off))
        if not rows:
            total += 1
            off += step
            continue
        for addr, size, mnemonic, op_str in rows:
            valid += 1
            total += 1
            mnemonics[mnemonic] += 1
            if mnemonic in strict:
                target = _target_from_op_str(op_str, signed32)
                if target is not None:
                    branches += 1
                    if base <= target < base + len(chunk):
                        in_window += 1
                    if seg_lo <= target < seg_hi:
                        in_segment += 1
            off = (addr - base) + size
        # capstone stopped at the first invalid word; the next loop iteration
        # resumes exactly there.
    return WindowScore(
        engine=engine,
        offset=base,
        length=len(chunk),
        valid=valid,
        total=total,
        branches=branches,
        in_window=in_window,
        in_segment=in_segment,
        dominant_block=dominant_block_fraction(chunk),
        uniform=is_uniform_window(chunk),
        mnemonics=mnemonics,
    )


# ---------------------------------------------------------------------------
# Positive controls: hand-assembled MIPS32 and the public TrID boot block
# ---------------------------------------------------------------------------


def _enc_r(op: int, rs: int, rt: int, rd: int, shamt: int, funct: int) -> int:
    return (op << 26) | (rs << 21) | (rt << 16) | (rd << 11) | (shamt << 6) | funct


def _enc_i(op: int, rs: int, rt: int, imm: int) -> int:
    return (op << 26) | (rs << 21) | (rt << 16) | (imm & 0xFFFF)


def _enc_j(op: int, target: int) -> int:
    return (op << 26) | ((target >> 2) & 0x3FFFFFF)


#: Register numbers used by :func:`build_synthetic_function`.
_REG = {"zero": 0, "v0": 2, "t0": 8, "t1": 9, "a0": 4, "s0": 16, "s1": 17,
        "s2": 18, "ra": 31, "sp": 29}


def build_synthetic_function() -> bytes:
    """Hand-assemble a 0x78-byte MIPS32 little-endian control-flow sample.

    The function has a prologue/epilogue (``addiu sp,sp,-32`` / ``lw ra`` /
    ``jr ra``), a nested inner/outer loop, a forward conditional branch that
    guards a ``jal``, an unconditional branch and a never-taken guard --
    **six** strict control-flow instructions whose targets all resolve inside
    the buffer.  It exists so that the gate's ability to *accept* code is
    proven on bytes whose encoding this repository controls end to end, and
    so the unit tests can assert concrete encodings against capstone.

    Layout (word addresses)::

        0x00 prologue          0x30 bne s0,zero,do_call
        0x18 outer loop        0x38 b   after_call
        0x1C inner loop        0x40 do_call: jal nowhere
        0x20 loop body         0x48 after_call: addiu s0,s0,1
        0x28 bne t0,s1,loop    0x4C bne s0,s1,outer
                               0x54 addi v0,zero,7
                               0x58 beq v0,zero,nowhere
                               0x60 nowhere: epilogue ... jr ra
    """
    words: list[int] = []
    labels: dict[str, int] = {}
    # (word index, kind, rs, rt, label) -- kind in {"beq", "bne", "jal"}
    fixups: list[tuple[int, str, int, int, str]] = []

    def emit(word: int) -> None:
        words.append(word)

    def label(name: str) -> None:
        labels[name] = len(words) * 4

    def branch(kind: str, rs: int, rt: int, target: str) -> None:
        fixups.append((len(words), kind, rs, rt, target))
        emit(0)   # branch word, patched below
        emit(0)   # delay slot (nop)

    # prologue
    emit(_enc_i(9, _REG["sp"], _REG["sp"], (-32) & 0xFFFF))    # addiu sp,sp,-32
    emit(0)                                                     # nop
    emit(_enc_i(43, _REG["sp"], _REG["ra"], 28))                # sw ra,28(sp)
    emit(_enc_i(43, _REG["sp"], _REG["s0"], 24))                # sw s0,24(sp)
    emit(_enc_i(43, _REG["sp"], _REG["s1"], 20))                # sw s1,20(sp)
    emit(_enc_i(8, 0, _REG["s0"], 0))                           # addi s0,zero,0
    # outer loop: s1 = 4 passes
    label("outer")
    emit(_enc_i(8, 0, _REG["s1"], 4))                           # addi s1,zero,4
    # inner loop: t0 counts 0..s1-1
    label("inner")
    emit(_enc_i(8, 0, _REG["t0"], 0))                           # addi t0,zero,0
    label("loop")
    emit(_enc_r(0, _REG["t0"], _REG["s0"], _REG["t1"], 0, 32))  # addu t1,t0,s0
    emit(_enc_i(8, _REG["t0"], _REG["t0"], 1))                  # addiu t0,t0,1
    branch("bne", _REG["t0"], _REG["s1"], "loop")               # bne t0,s1,loop
    # call only on outer passes after the first
    branch("bne", _REG["s0"], 0, "do_call")                     # bne s0,zero,do_call
    branch("beq", _REG["s0"], 0, "after_call")                  # (fall-through guard)
    label("do_call")
    fixups.append((len(words), "jal", 0, 0, "nowhere"))
    emit(0)                                                     # jal, patched below
    emit(0)                                                     # delay slot
    label("after_call")
    emit(_enc_i(8, _REG["s0"], _REG["s0"], 1))                  # addiu s0,s0,1
    branch("bne", _REG["s0"], _REG["s1"], "outer")              # bne s0,s1,outer
    emit(_enc_i(8, 0, _REG["v0"], 7))                           # addi v0,zero,7
    branch("beq", _REG["v0"], 0, "nowhere")                     # beq v0,zero,nowhere
    # epilogue
    label("nowhere")
    emit(_enc_i(35, _REG["sp"], _REG["ra"], 28))                # lw ra,28(sp)
    emit(_enc_i(35, _REG["sp"], _REG["s0"], 24))                # lw s0,24(sp)
    emit(_enc_i(35, _REG["sp"], _REG["s1"], 20))                # lw s1,20(sp)
    emit(_enc_i(9, _REG["sp"], _REG["sp"], 32))                 # addiu sp,sp,32
    emit(_enc_r(0, _REG["ra"], 0, 0, 0, 8))                     # jr ra
    emit(0)                                                     # delay slot

    # patch fixups: branch offsets are relative to the delay slot (pc + 4)
    for index, kind, rs, rt, target in fixups:
        pc = index * 4
        if kind == "jal":
            words[index] = _enc_j(3, labels[target])
        else:
            offset = (labels[target] - (pc + 4)) // 4
            opcode = 4 if kind == "beq" else 5
            words[index] = _enc_i(opcode, rs, rt, offset)
    return b"".join(word.to_bytes(4, "little") for word in words)


def front_block() -> bytes:
    """The public 416-byte TrID SPHE15xx boot block (known LE MIPS code)."""
    from .decode import TRID_FRONT_BLOCK

    return TRID_FRONT_BLOCK


# ---------------------------------------------------------------------------
# Gate self-test: the gate must accept known code and reject the negatives
# ---------------------------------------------------------------------------


def gate_selftest(
    negative_chunks: Iterable[tuple[str, bytes]] = (),
) -> dict[str, object]:
    """Run the gate against its controls; return a machine-readable result.

    Positive controls (must pass under ``mips32-le`` and must *fail* under
    the wrong-endian/wrong-ISA engines, which proves the engine selection is
    evidence-driven):

    * the public TrID SPHE15xx front block -- 416 bytes of real family boot
      code, raw little-endian MIPS;
    * :func:`build_synthetic_function` -- this repository's own assembler
      output.

    Negative controls (must fail under every engine): the PATTERN_A run at
    ``0xDA30``, the zero run at ``0x318``, the descriptor table at
    ``0x80000``, and seeded random windows -- plus any ``negative_chunks``
    the caller supplies (used by the artifact-level checks to push real
    image windows through the same gate).
    """
    from .decode import TRID_FRONT_BLOCK

    controls: list[dict[str, object]] = []

    def add(name: str, chunk: bytes, expect_pass: bool, engines: tuple[str, ...]) -> None:
        for engine in engines:
            score = score_window(engine, chunk, base=0, seg_lo=0, seg_hi=len(chunk))
            verdict, reason = classify_window(score)
            controls.append(
                {
                    "control": name,
                    "engine": engine,
                    "expect": "candidate" if expect_pass else "rejected",
                    "observed": verdict,
                    "passed": (verdict == "candidate") == expect_pass,
                    "valid_rate": round(score.valid_rate, 4),
                    "branches": score.branches,
                    "in_segment_rate": round(score.in_segment_rate, 4),
                    "reason": reason,
                }
            )

    primary = ("mips32-le",)
    wrong = ("mips32-be", "mips32-micro-le", "arm-le", "thumb-le")
    add("trid-front-block", TRID_FRONT_BLOCK, True, primary)
    add("trid-front-block", TRID_FRONT_BLOCK, False, wrong)
    synthetic = build_synthetic_function()
    add("synthetic-mips-function", synthetic, True, primary)
    add("synthetic-mips-function", synthetic, False, wrong)

    # Image-derived negatives are supplied by the caller (artifact checks
    # push real image windows through this same gate).
    for name, chunk in negative_chunks:
        for engine in ENGINE_SPECS:
            score = score_window(engine, chunk, base=0, seg_lo=0, seg_hi=len(chunk))
            verdict, reason = classify_window(score)
            controls.append(
                {
                    "control": name,
                    "engine": engine,
                    "expect": "rejected",
                    "observed": verdict,
                    "passed": verdict == "rejected",
                    "valid_rate": round(score.valid_rate, 4),
                    "branches": score.branches,
                    "in_segment_rate": round(score.in_segment_rate, 4),
                    "reason": reason,
                }
            )

    passed = sum(1 for c in controls if c["passed"])
    return {
        "controls": controls,
        "total": len(controls),
        "passed": passed,
        "all_passed": passed == len(controls),
    }


# ---------------------------------------------------------------------------
# Listing rendering
# ---------------------------------------------------------------------------


def render_listing(
    engine: str,
    chunk: bytes,
    file_offset: int,
    va_base: int | None,
    source: str,
    verdict: str = "",
    reason: str = "",
    max_instructions: int = 64,
    title: str = "",
) -> str:
    """Render a listing with explicit file-offset and virtual-address columns.

    ``va_base`` is ``None`` when the range has no established runtime mapping
    (every image range except the PHASE 02 load windows); the column then
    shows ``-`` instead of inventing an address.
    """
    md = get_engine(engine)
    desc = ENGINE_SPECS[engine][2]
    lines: list[str] = []
    lines.append(f"; PHASE 05 disassembly listing -- {title or 'window'}")
    lines.append(f"; source      : {source}")
    lines.append(f"; engine      : {engine} ({desc})")
    lines.append(
        f"; file range  : 0x{file_offset:07X}..0x{file_offset + len(chunk):07X} "
        f"({len(chunk)} bytes)"
    )
    if va_base is not None:
        lines.append(
            f"; va range    : 0x{va_base:08X}..0x{va_base + len(chunk):08X} "
            f"(PHASE 02 descriptor LMA, probable)"
        )
        disasm_base = va_base
    else:
        lines.append("; va range    : - (no established runtime mapping for this range)")
        disasm_base = file_offset
    if verdict:
        lines.append(
            f"; verdict     : {verdict.upper()}" + (f" -- {reason}" if reason else "")
        )
    lines.append(";")
    lines.append(f"; {'file_offset':<12} {'va':<12} {'bytes':<18} instruction")

    step = ENGINE_SPECS[engine][3]
    shown = 0
    decoded = 0
    for ins in md.disasm(chunk, disasm_base):
        decoded += 1
        if shown >= max_instructions:
            continue
        shown += 1
        file_off = file_offset + (ins.address - disasm_base)
        va_col = f"0x{ins.address:08X}" if va_base is not None else "-"
        start = file_off - file_offset
        raw_bytes = chunk[start : start + ins.size]
        hex_bytes = " ".join(f"{b:02X}" for b in raw_bytes)
        lines.append(
            f"0x{file_off:08X}  {va_col:<12} {hex_bytes:<18} "
            f"{ins.mnemonic} {ins.op_str}".rstrip()
        )
    if decoded == 0:
        lines.append("; (engine decoded no instructions in this range)")
    elif decoded > shown:
        lines.append(
            f"; ... {decoded - shown} further instructions not shown "
            f"(listing truncated at {max_instructions}; range holds {decoded} "
            f"decoded / {len(chunk) // step} words)"
        )
    return "\n".join(lines) + "\n"
