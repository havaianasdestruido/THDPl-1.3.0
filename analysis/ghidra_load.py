#!/usr/bin/env python
"""Apply the PHASE 05 disassembly project to a Ghidra program.

Run this as a Ghidra post-script on a host that has Ghidra >= 10.2 and a JDK
(the PHASE 05 analysis environment has neither, which is why the project
itself is the tracked JSON deliverable and this script is labelled
untested-there):

    analyzeHeadless analysis firmware \\
        -import bin/TroyHDPlatinum_v1_3_0.bin \\
        -loader BinaryLoader -loader-baseAddr 0x0 \\
        -processor MIPS:LE:32:default \\
        -postScript analysis/ghidra_load.py analysis/firmware-project.json

The JSON schema it consumes (``analysis/firmware-project.json``) uses hex
strings for every address/length and string permissions (``r-x``); this
script parses those itself so the JSON stays human-diffable.

What it does, in order:
  1. renames the imported block to the project's ``container-image`` block;
  2. creates every runtime memory block whose bytes exist in the file
     (``init_state: plaintext-bytes-available`` -- the plaintext/header
     segments) and copies their bytes from the file-offset range to the
     load address;
  3. creates ``encoded-no-bytes`` blocks as *uninitialized* memory with a
     comment naming the PHASE 04 blocker -- encoded regions are never given
     fake bytes at a runtime address;
  4. bookmarks every entry candidate, vector and string anchor;
  5. prints a summary so the headless log carries what happened.

The script is deliberately Jython-2.7 compatible (Ghidra's classic script
engine): no f-strings, no pathlib.  It only manipulates the program Ghidra
gave it -- it never touches the .bin file.
"""

from __future__ import print_function

import json
import sys


def _int(hex_or_int):
    """Parse the JSON's ``0x...`` strings (or plain ints)."""
    if isinstance(hex_or_int, int):
        return hex_or_int
    return int(str(hex_or_int), 16) if str(hex_or_int).startswith("0x") else int(hex_or_int)


def _load_project(path):
    with open(path, "r") as handle:
        return json.load(handle)


def _apply(program, project, monitor, log):
    """Program -> None; raises on missing Ghidra APIs so failures are loud."""
    from ghidra.program.model.symbol import SourceType

    memory = program.getMemory()
    bookmarker = program.getBookmarkManager()
    base = program.getImageBase()

    # 1. container block ------------------------------------------------------
    container = project["container_file_block"]
    block_iter = memory.getBlocks()
    while block_iter.hasNext():
        block = block_iter.next()
        if block.getName() in (".ram", "ram", "loader"):
            block.setName(str(container["name"]), SourceType.USER_DEFINED)
            block.setComment(str(container.get("note", "")), SourceType.USER_DEFINED)
            log("renamed import block -> %s" % container["name"])
            break

    # 2/3. runtime blocks -----------------------------------------------------
    for spec in project["memory_blocks"]:
        name = str(spec["name"])
        start = base.add(_int(spec["base_address"]))
        size = _int(spec["length"])
        if memory.getBlock(start) is not None:
            log("block %s already present at %s" % (name, start))
            continue
        perms = str(spec.get("permissions", "r--"))
        readable, writable = "r" in perms, "w" in perms
        executable = "x" in perms
        block = memory.createUninitializedBlock(name, start, size, False)
        block.setRead(readable)
        block.setWrite(writable)
        block.setExecute(executable)

        if spec.get("init_state") == "plaintext-bytes-available":
            # file bytes ARE the runtime bytes: copy file range -> load addr
            file_off = _int(spec["file_offset"])
            file_len = _int(spec["file_length"])
            src = base.add(file_off)
            tmp = bytearray(file_len)
            memory.getBytes(src, tmp)   # read file_len bytes at the file offset
            memory.setBytes(start, tmp)  # write them at the load address
            block.setComment(
                "%s | %s" % (spec.get("permission_basis", ""), spec.get("va_basis", "")),
                SourceType.USER_DEFINED,
            )
            log("created %s [%s, +%#x) r=%s w=%s x=%s (bytes copied from +%#x)"
                % (name, start, size, readable, writable, executable, file_off))
        else:
            blocker = str(spec.get("blocker") or "PHASE 04 blocker")
            block.setComment(
                "ENCODED - %s; %s. PHASE 05 must not disassemble stored ciphertext."
                % (spec.get("init_state", "pending"), blocker),
                SourceType.USER_DEFINED,
            )
            log("created %s [%s, +%#x) UNINITIALIZED (%s)"
                % (name, start, size, spec.get("init_state", "pending")))

    # 4. entries + vectors + string anchors -----------------------------------
    for entry in project["entry_candidates"]:
        addr = base.add(_int(entry["address"]))
        bookmarker.setBookmark(
            addr, "Entry", "ENTRY-CANDIDATE",
            "%s rank %s - %s" % (entry["segment"], entry["rank"], entry["confidence"]),
        )
        log("bookmark entry %s at %s (rank %s)"
            % (entry["segment"], addr, entry["rank"]))
    for vector in project["vectors"]:
        addr = base.add(_int(vector["address"]))
        bookmarker.setBookmark(addr, "Note", "VECTOR",
                               "%s - %s" % (vector["name"], vector.get("status", "")))
        log("bookmark vector %s at %s" % (vector["name"], addr))
    for anchor in project["string_anchors"]:
        for offset in anchor.get("offsets", []):
            addr = base.add(_int(offset))
            bookmarker.setBookmark(addr, "Note", "STRING-ANCHOR",
                                   "%s @ file %s" % (anchor["anchor"], offset))


def run_script(project_path, program, monitor, log):
    project = _load_project(project_path)
    log("project: %s (%s), language %s, blocks=%d, entries=%d, vectors=%d, blockers=%d"
        % (project.get("project_name"), project.get("schema"),
           project["language"]["ghidra_id"], len(project["memory_blocks"]),
           len(project["entry_candidates"]), len(project["vectors"]),
           len(project.get("blockers", []))))
    _apply(program, project, monitor, log)


def _main():
    args = sys.argv[1:]
    if not args:
        print("usage: ghidra_load.py <analysis/firmware-project.json>")
        return 2
    project_path = args[0]

    try:
        from ghidra.app.script import GhidraScript
    except ImportError:
        # Not running inside Ghidra: fail loudly rather than pretend.
        print("ERROR: Ghidra APIs not importable - this script must run as a "
              "Ghidra post-script (see the recipe in reports/executable-map.md).")
        return 3

    current = GhidraScript.getCurrentProgram() if hasattr(GhidraScript, "getCurrentProgram") else None
    if current is None:
        print("ERROR: no current program")
        return 3
    monitor = GhidraScript.getMonitor() if hasattr(GhidraScript, "getMonitor") else None
    run_script(project_path, current, monitor,
               lambda msg: print("[ghidra_load] " + msg))
    return 0


if __name__ == "__main__":
    sys.exit(_main())
