"""Standalone verification gate: every signature in research/signatures.json
must verify in EVERY listed build:

  aob      — pattern yields EXACTLY ONE unique match, at the recorded RVA
  data     — byte pattern found in the data ranges at the recorded RVA
  rti_slot — the RTTI walk (_ZTS -> _ZTI -> _ZTV, RELA-based) resolves the
             class vtable and the recorded slot points at the recorded RVA

Exits non-zero on any violation — CI blocks the native build when this fails,
guaranteeing the shipped anchors are real in every supported build.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, Optional, Tuple

from .elflib import Arm64Elf
from . import aob


def load_builds(doc: dict, binaries: list) -> Dict[str, Arm64Elf]:
    builds: Dict[str, Arm64Elf] = {}
    for spec in binaries:
        version, path = spec.split("=", 1)
        builds[version] = Arm64Elf(path)
    if not builds:
        for version in doc.get("builds", []):
            p = Path("build/re") / version / "libminecraftpe.so"
            if p.exists():
                builds[version] = Arm64Elf(str(p))
    return builds


def _expected_rva(entry: dict, bname: str) -> Optional[int]:
    raw = entry.get("rvas", {}).get(bname)
    if raw is None:
        return None
    return int(raw, 16) if isinstance(raw, str) else int(raw)


def verify_rti_slot(entry: dict, elfobj: Arm64Elf,
                    bname: str) -> Tuple[bool, Optional[int], str]:
    """The vtable slot resolved through the RTTI walk must point at the
    recorded RVA (slot index counted from the vptr address point)."""
    rti = entry.get("rtti") or ""
    slot = int(entry.get("slot", 0))
    expect = _expected_rva(entry, bname)
    survey = elfobj.rtti_survey([rti], elfobj.build_image())
    info = survey.get(rti, {})
    if not info.get("ztv"):
        return False, None, "RTTI walk failed"
    slots = info.get("slots", [])
    if slot >= len(slots):
        return False, None, f"slot {slot} out of range ({len(slots)} slots)"
    hit = slots[slot]
    if expect is None:
        return False, hit, "no expected RVA recorded"
    if hit != expect:
        return False, hit, f"slot {slot} -> {hex(hit)} != expected {hex(expect)}"
    return True, hit, ""


def verify_entry(entry: dict, elfobj: Arm64Elf,
                 bname: str) -> Tuple[bool, object, str, object]:
    """Returns (ok, matches, why, first_hit)."""
    kind = entry.get("kind", "aob")
    expect = _expected_rva(entry, bname)
    if kind == "rti_slot":
        good, first, why = verify_rti_slot(entry, elfobj, bname)
        return good, (1 if good else 0), why, first
    pattern_str = entry.get("pattern")
    if not pattern_str:
        return False, 0, "MISSING PATTERN", None
    pb, pm = aob.ida_pattern_to_bytes(pattern_str)
    scan_data = kind == "data"
    res = aob.verify_bytes_pattern(elfobj, pb, pm, expect,
                                   scan_data=scan_data)
    good = res["matches"] == 1 and res.get("at_expected") is True
    why = "" if good else (
        f"{res['matches']} matches (need exactly 1)"
        if res["matches"] != 1 else
        f"first hit not at expected RVA {hex(expect) if expect else '-'}")
    return good, res["matches"], why, res["first"]


def verify(doc: dict, builds: Dict[str, Arm64Elf]) -> bool:
    ok = True
    print(f"{'signature':<24}{'build':<14}{'matches':>8}  {'first hit':<12}result")
    for entry in doc.get("signatures", []):
        for bname in doc.get("builds", []):
            if bname not in builds:
                print(f"{entry['id']:<24}{bname:<14}{'-':>8}  {'-':<12}NO BINARY")
                ok = False
                print(f"::error::signature {entry['id']}: no binary for {bname}")
                continue
            good, matches, why, first = verify_entry(entry, builds[bname],
                                                     bname)
            ok = ok and good
            print(f"{entry['id']:<24}{bname:<14}{matches:>8}  "
                  f"{hex(first) if isinstance(first, int) and first else '-':<12}"
                  f"{'OK' if good else 'FAIL'}")
            if not good:
                print(f"::error::signature {entry['id']} on {bname}: FAIL — {why}")
    return ok


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--signatures", default="research/signatures.json")
    ap.add_argument("--binaries", nargs="*", default=[],
                    help="VERSION=path overrides (default: build/re/<v>/)")
    args = ap.parse_args()

    doc = json.loads(Path(args.signatures).read_text())
    builds = load_builds(doc, args.binaries)
    if not builds:
        print("no binaries available for verification", file=sys.stderr)
        sys.exit(2)
    ok = verify(doc, builds)
    print("\nVERIFIED" if ok else "\nVERIFICATION FAILED")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
