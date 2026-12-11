"""Evidence-led PHASE 05 executable inventory and disassembly project manifest."""
from __future__ import annotations
import csv, hashlib, json
from pathlib import Path
from .artifact import REPO_ROOT, DEFAULT_INPUT, load_expectations

ARCH = {"processor": "MIPS:LE:32 (provisional)", "endianness": "little", "instruction_bytes": 4,
        "evidence": "PHASE 02 family-level hypothesis only; not instruction-confirmed",
        "entry_point": None, "status": "blocked-until-payload-decoding"}

def build():
    image_path = REPO_ROOT / DEFAULT_INPUT
    data = image_path.read_bytes()
    expected = load_expectations()
    sha = hashlib.sha256(data).hexdigest()
    if len(data) != int(expected["size_bytes"]) or sha != expected["sha256"]:
        raise ValueError("input does not match evidence/artifact-expectations.json")
    regions = json.loads((REPO_ROOT / "reports/region-map.json").read_text())["regions"]
    decoded = json.loads((REPO_ROOT / "decoded/manifest.json").read_text())
    blockers = {x["region"]: x for x in decoded["blocked"]}
    rows=[]
    for r in regions:
        start=int(r["offset_int"]); length=int(r["length_int"])
        label=r["label"]
        blocked=blockers.get(label) or next((b for b in decoded["blocked"] if b["offset"] == r["offset"]), None)
        # No bytes are called code merely because a processor hypothesis exists.
        if blocked:
            classification="encoded-or-blocked"
            rationale=blocked["blocker"]
        elif r["kind"] in ("padding", "zero-fill"):
            classification="non-code"
            rationale="classified as padding/zero-fill by PHASE 01; no executable evidence"
        else:
            classification="unclassified-not-code"
            rationale="no decoded instruction stream or validated executable signature"
        rows.append({"label":label,"file_offset":f"0x{start:08X}","length":f"0x{length:X}","file_end_exclusive":f"0x{start+length:X}","runtime_address":"","runtime_end_exclusive":"","isa":"","classification":classification,"confidence":"unresolved","sha256":hashlib.sha256(data[start:start+length]).hexdigest(),"evidence":rationale})
    return {"artifact":{"path":DEFAULT_INPUT.as_posix(),"size":len(data),"sha256":sha},"rows":rows}

def scan():
    result=build(); out=REPO_ROOT/"reports/executable-map.csv"
    fields=list(result["rows"][0])
    with out.open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields,lineterminator="\n"); w.writeheader(); w.writerows(result["rows"])
    project={"schema":"thdpl/disassembly-project/v1","artifact":result["artifact"],"architecture":ARCH,
      "image":{"format":"raw firmware container","base_address":None,"addressing":"per-region; unresolved until a region is decoded","default_permissions":"read-only; no code blocks auto-created"},
      "regions":result["rows"],"policy":"Do not disassemble encoded bytes. Establish memory blocks only after validated decode and address evidence."}
    (REPO_ROOT/"analysis/firmware-project.json").write_text(json.dumps(project,indent=2)+"\n")
    candidates=sum(r["classification"]=="candidate-code" for r in result["rows"])
    lines=["# PHASE 05 — Executable inventory and disassembly project","", "**Status:** inventory complete; disassembly blocked by PHASE 04 (no validated decoded payload).",f"**Input:** `{DEFAULT_INPUT.as_posix()}` — `{result['artifact']['sha256']}`","", "## Result","",f"Scanned {len(result['rows'])} mapped regions against the PHASE 01 region map and PHASE 04 decoded/blocked manifest. Confirmed executable ranges: **{candidates}**. No raw bytes are promoted to code based on the provisional MIPS hypothesis.","", "The supported processor hypothesis remains MIPS little-endian, 32-bit, but is not verified by instruction decoding. All encoded regions remain blocked; runtime addresses and entry point are intentionally blank. `analysis/firmware-project.json` is an equivalent, tool-neutral project specification, not a fabricated Ghidra project.","", "## Reproduction","", "```sh", "python3 tools/phase05 scan", "python3 tools/phase05 verify", "make phase05", "```","", "## Handoff","", "To continue into actual disassembly, obtain a valid decoder/key or matching plaintext sample, then validate instruction stream and load address. Only then populate runtime addresses, vector/entry candidates, code/data permissions, and Ghidra memory blocks. No safe vector, branch-target or prologue claims can be made from encoded bytes.","", "## Region ledger","", "See `reports/executable-map.csv` for file ranges, classification, per-range SHA-256 and blockers.",""]
    (REPO_ROOT/"reports/executable-map.md").write_text("\n".join(lines))
    return result

def verify():
    expected=build(); path=REPO_ROOT/"reports/executable-map.csv"
    with path.open(newline="") as f: rows=list(csv.DictReader(f))
    if rows != expected["rows"]: raise ValueError("executable-map.csv differs from current artifact-derived inventory")
    proj=json.loads((REPO_ROOT/"analysis/firmware-project.json").read_text())
    if proj.get("artifact") != expected["artifact"] or len(proj.get("regions",[])) != len(expected["rows"]): raise ValueError("project manifest mismatch")
    if any(r["classification"]=="candidate-code" for r in rows): raise ValueError("unsupported code classification")
    return len(rows)
