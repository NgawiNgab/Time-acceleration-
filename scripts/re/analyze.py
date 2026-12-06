"""Static analysis report for libminecraftpe.so (arm64-v8a) — pyelftools +
capstone only, no Ghidra.

Produces the evidence needed to pin down the authoritative world tick and the
time progression functions across the 1.26.66.1 (anchor) and 1.26.60.4
(validation) builds:

  1. dynsym survey — mangled Itanium names are dlsym-able when exported.
  2. RTTI survey — _ZTS/_ZTI/_ZTV for Level / ServerLevel / Dimension /
     LevelData / SetTimePacket via RELATIVE-relocation reconstruction; vtable
     slot arrays give a stable cross-build correspondence map.
  3. vtable pairing — same slot order in both builds maps a semantically
     identified slot to its counterpart build.
  4. string xrefs — ADRP+ADD pair scan for game strings such as
     "dodaylightcycle" to locate the time-progression code path.
  5. function dumps — hex + disassembly of candidate functions for review.
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Dict, List, Optional

import numpy as np

from .elflib import Arm64Elf, dump_vtable_slots, find_qword_hits
from . import aob

DEFAULT_CLASSES = ["5Level", "11ServerLevel", "9Dimension", "8LevelData",
                   "13SetTimePacket", "11ClientLevel"]

TARGET_SYMBOLS = [
    "_ZN5Level4tickEv",          # Level::tick()
    "_ZN11ServerLevel4tickEv",   # ServerLevel::tick()
    "_ZN9Dimension4tickEv",      # Dimension::tick()
    "_ZN5Level7getTimeEv",       # Level::getTime()
    "_ZN5Level7setTimeEi",       # Level::setTime(int)
    "_ZN9LevelData7getTimeEv",   # LevelData::getTime()
    "_ZN9LevelData7setTimeEi",   # LevelData::setTime(int)
]

XREF_STRINGS_DEFAULT = ["dodaylightcycle", "doweathercycle"]


def report_dynsym(elfobj: Arm64Elf, name: str) -> str:
    lines = [f"## dynsym survey — {name}"]
    table = elfobj.dynsym()
    lines.append(f"total exported (defined) dynsym entries: {len(table)}")
    for sym in TARGET_SYMBOLS:
        hit = table.get(sym)
        lines.append(f"  {'HIT ' if hit else 'MISS'} {sym}" +
                     (f"  vaddr={hit[0]:#x} size={hit[1]}" if hit else ""))
    sample = sorted(table.keys())[:12]
    lines.append("sample exports: " + ", ".join(sample))
    return "\n".join(lines)


def report_rtti(elfobj: Arm64Elf, img: bytearray, name: str,
                classes: List[str]) -> Dict[str, dict]:
    lines = [f"## RTTI survey — {name}"]
    survey = elfobj.rtti_survey(classes, img)
    for cls, info in survey.items():
        if info["ztv"]:
            lines.append(
                f"  {cls}: _ZTS={info['zts']:#x} _ZTI={info['zti']:#x} "
                f"_ZTV={info['ztv']:#x} slots={len(info['slots'])}")
        else:
            lines.append(f"  {cls}: NOT FOUND")
    print("\n".join(lines))
    return survey


def slot_correspondence(survey_a: Dict[str, dict], survey_b: Dict[str, dict],
                        name_a: str, name_b: str) -> str:
    lines = [f"## vtable slot correspondence ({name_a} vs {name_b})"]
    for cls in survey_a:
        sa, sb = survey_a[cls]["slots"], survey_b[cls]["slots"]
        if not sa or not sb:
            continue
        n = min(len(sa), len(sb))
        lines.append(f"### {cls} ({len(sa)} vs {len(sb)} slots)")
        for i in range(n):
            lines.append(f"  slot {i:3d}: {sa[i] - survey_a[cls]['ztv'] - 16:#010x}"
                         f"  <->  {sb[i] - survey_b[cls]['ztv'] - 16:#010x}"
                         f"  (abs {sa[i]:#x} / {sb[i]:#x})")
    return "\n".join(lines)


# ---- ADRP+ADD xref scan (numpy-accelerated) ---------------------------------

def _decode_adrp(word: int, pc: int) -> Optional[int]:
    if (word & 0x9F000000) != 0x90000000:
        return None
    rd = word & 0x1F
    immlo = (word >> 29) & 0x3
    immhi = (word >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):
        imm -= 1 << 21
    page = ((pc & ~0xFFF) + (imm << 12)) & 0xFFFFFFFFFF
    return (rd << 64) | page  # pack reg+page


def string_xrefs(elfobj: Arm64Elf, img: bytearray, needle: str,
                 limit: int = 32) -> List[int]:
    """Function vaddrs that reference a string via ADRP(+ADD/LDR)."""
    base = elfobj.image_base()
    str_vaddr = img.find(needle.encode() + b"\x00")
    if str_vaddr < 0:
        str_vaddr = img.find(needle.encode())
    if str_vaddr < 0:
        return []
    target = base + str_vaddr
    target_page = target & ~0xFFF
    low12 = target & 0xFFF

    hits: List[int] = []
    for lo, hi in elfobj.exec_ranges:
        seg = np.frombuffer(img[lo - base:hi - base], dtype="<u4")
        pc = np.nonzero((seg & 0x9F000000) == 0x90000000)[0]
        for idx in pc.tolist():
            pc_va = lo + idx * 4
            dec = _decode_adrp(int(seg[idx]), pc_va)
            if dec is None:
                continue
            reg, page = dec >> 64, dec & ((1 << 64) - 1)
            if page != target_page:
                continue
            # look for the pairing ADD (imm12 == low12) within 8 words
            paired = False
            for k in range(idx + 1, min(idx + 9, len(seg))):
                w = int(seg[k])
                if (w & 0xFFC00000) == 0x91000000:
                    imm12 = (w >> 10) & 0xFFF
                    rn = (w >> 5) & 0x1F
                    if rn == reg and imm12 == low12:
                        paired = True
                        break
            if paired:
                hits.append(pc_va)
                if len(hits) >= limit:
                    return hits
    return hits


def function_start_before(elfobj: Arm64Elf, vaddr: int, max_back: int = 0x4000) -> int:
    """Walks back to the nearest plausible AArch64 function start (STP x29)."""
    img = elfobj.build_image()
    base = elfobj.image_base()
    off = vaddr - base
    for back in range(0, max_back, 4):
        i = off - back
        if i < 0:
            break
        w = struct.unpack_from("<I", img, i)[0]
        # stp x29, x30, [sp, #imm]!  or  paciasp / sub sp
        if w == 0xD503233F:  # PACIASP
            return base + i
        if (w & 0xFFE00000) == 0xA9800000 or (w & 0xFFE00000) == 0xA9A00000:
            w2 = struct.unpack_from("<I", img, i + 4)[0]
            if w2 == 0x910003FF or (w2 & 0xFF000000) == 0xD1000000:
                return base + i
    return vaddr


def report_string_xrefs(elfobj: Arm64Elf, img: bytearray, name: str,
                        strings: List[str]) -> str:
    lines = [f"## string xrefs — {name}"]
    for needle in strings:
        refs = string_xrefs(elfobj, img, needle)
        lines.append(f'  "{needle}": {len(refs)} ADRP+ADD references')
        for r in refs[:12]:
            fn = function_start_before(elfobj, r)
            lines.append(f"    ref at {r:#x} (function ~{fn:#x})")
    return "\n".join(lines)


def dump_function(elfobj: Arm64Elf, vaddr: int, num_insns: int = 64) -> str:
    lines = [f"## function dump at {vaddr:#x}"]
    insns = aob.disassemble(elfobj, vaddr, num_insns * 4)
    for i, insn in enumerate(insns):
        raw = struct.unpack("<I", insn.bytes[:4])[0]
        lines.append(f"  {vaddr + i * 4:#010x}: {raw:08x}  {insn.mnemonic} {insn.op_str}")
    return "\n".join(lines)


def analyze_binary(path: str, classes: List[str], strings: List[str]) -> dict:
    name = Path(path).parent.name
    elfobj = Arm64Elf(path)
    out: dict = {"binary": path, "name": name}

    print(f"\n================ {name} ================")
    print(report_dynsym(elfobj, name))

    img = elfobj.build_image()
    survey = report_rtti(elfobj, img, name, classes)
    out["rtti"] = {k: {"zts": v["zts"], "zti": v["zti"], "ztv": v["ztv"],
                       "slots": v["slots"]} for k, v in survey.items()}

    print(report_string_xrefs(elfobj, img, name, strings))
    xrefs = {s: string_xrefs(elfobj, img, s) for s in strings}
    out["string_xrefs"] = xrefs

    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("binaries", nargs="+", help="libminecraftpe.so paths")
    ap.add_argument("--classes", default=",".join(DEFAULT_CLASSES))
    ap.add_argument("--strings", default=",".join(XREF_STRINGS_DEFAULT))
    ap.add_argument("--dump", nargs="*", default=[],
                    help="vaddr=function_start,instructions  (per binary)")
    ap.add_argument("--json-out", default=None)
    args = ap.parse_args()

    classes = [c for c in args.classes.split(",") if c]
    strings = [s for s in args.strings.split(",") if s]

    results = []
    for path in args.binaries:
        results.append(analyze_binary(path, classes, strings))

    if len(results) == 2:
        a, b = results
        print()
        print(slot_correspondence(a["rtti"], b["rtti"], a["name"], b["name"]))

    for spec in args.dump:
        if "=" not in spec:
            continue
        vaddr_s, count_s = spec.split("=")
        for res in results:
            print()
            print(dump_function(Arm64Elf(res["binary"]),
                                int(vaddr_s, 0), int(count_s or 64)))

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
