"""Standalone verification gate: every signature in research/signatures.json
must yield EXACTLY ONE unique match in EVERY listed build, located at the
recorded RVA. Exits non-zero on any violation — CI blocks the native build
when this fails, guaranteeing the shipped patterns are unique per build.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict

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


def verify(doc: dict, builds: Dict[str, Arm64Elf]) -> bool:
    ok = True
    print(f"{'signature':<24}{'build':<14}{'matches':>8}  {'first hit':<12}result")
    for entry in doc.get("signatures", []):
        pattern_str = entry.get("pattern")
        if not pattern_str:
            print(f"{entry['id']:<24}{'-':<14}{'-':>8}  {'-':<12}MISSING PATTERN")
            ok = False
            print(f"::error::signature {entry['id']}: MISSING PATTERN")
            continue
        pb, pm = aob.ida_pattern_to_bytes(pattern_str)
        for bname in doc.get("builds", []):
            if bname not in builds:
                print(f"{entry['id']:<24}{bname:<14}{'-':>8}  {'-':<12}NO BINARY")
                ok = False
                print(f"::error::signature {entry['id']}: no binary for {bname}")
                continue
            elfobj = builds[bname]
            res = aob.verify_bytes_pattern(elfobj, pb, pm,
                                           entry.get("rvas", {}).get(bname))
            good = res["matches"] == 1 and res.get("at_expected") is True
            ok = ok and good
            print(f"{entry['id']:<24}{bname:<14}{res['matches']:>8}  "
                  f"{hex(res['first']) if res['first'] else '-':<12}"
                  f"{'OK' if good else 'FAIL'}")
            if not good:
                why = (f"{res['matches']} matches (need exactly 1)"
                       if res["matches"] != 1 else
                       "first hit not at expected RVA "
                       f"{entry.get('rvas', {}).get(bname)}")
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
