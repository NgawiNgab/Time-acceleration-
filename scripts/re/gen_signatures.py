"""Generates cross-version AOB signatures and verifies them on every anchor
build (1.26.66.1) and validation build (1.26.60.4).

Targets come from either:
  * --from-dynsym: mangled names exported by BOTH builds (dlsym-able, and the
    pattern is a runtime fallback for builds that stop exporting them), or
  * --from-targets research/targets.json: manual per-build RVAs established by
    the analysis report (vtable slot correspondence / string xrefs).

For each target the generator tries candidate lengths (longest first) and
keeps the first pattern that yields EXACTLY ONE match in EVERY build, located
exactly at the expected function address. Raw addresses never enter the
pattern — all PC-relative immediates are '?'-masked.
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Dict, List, Optional

from .elflib import Arm64Elf
from . import aob

TARGET_SYMBOLS = {
    "LevelTick": "_ZN5Level4tickEv",
    "ServerLevelTick": "_ZN11ServerLevel4tickEv",
    "DimensionTick": "_ZN9Dimension4tickEv",
    "LevelGetTime": "_ZN5Level7getTimeEv",
    "LevelSetTime": "_ZN5Level7setTimeEi",
    "LevelDataGetTime": "_ZN9LevelData7getTimeEv",
    "LevelDataSetTime": "_ZN9LevelData7setTimeEi",
}

CANDIDATE_LENGTHS = [40, 32, 24, 20, 16, 12, 8, 6]


def _trim_at_padding(elfobj: Arm64Elf, vaddr: int, n: int) -> int:
    """Caps the instruction count at the first 2-word zero padding run."""
    data = elfobj.read_vaddr(vaddr, n * 4 + 8)
    words = struct.unpack(f"<{len(data)//4}I", data[: len(data)//4])
    for i in range(n):
        if i + 1 < len(words) and words[i] == 0 and words[i + 1] == 0:
            return max(i, 4)
    return n


def generate_for_target(name: str, builds: Dict[str, Arm64Elf],
                        rvas: Dict[str, int],
                        anchor: str) -> Optional[dict]:
    """Generates and cross-verifies one signature. Returns the JSON entry."""
    if anchor not in builds:
        raise ValueError(f"anchor build {anchor} missing")
    max_n = CANDIDATE_LENGTHS[0]
    for n in CANDIDATE_LENGTHS:
        n2 = _trim_at_padding(builds[anchor], rvas[anchor], n)
        pat = aob.build_pattern(builds[anchor], rvas[anchor], n2)
        if pat is None or pat.length < 8:
            continue
        verification = {}
        ok = True
        for bname, elfobj in builds.items():
            res = aob.verify_pattern(elfobj, pat, rvas.get(bname))
            verification[bname] = {
                "matches": res["matches"],
                "first": hex(res["first"]) if res["first"] else None,
                "at_expected": res.get("at_expected"),
            }
            if res["matches"] != 1 or not res.get("at_expected"):
                ok = False
        if ok:
            return {
                "id": name,
                "pattern": pat.to_ida_string(),
                "num_instructions": n2,
                "rvas": {k: hex(v) for k, v in rvas.items()},
                "verification": verification,
                "status": "VERIFIED",
            }
    entry = {
        "id": name,
        "pattern": None,
        "num_instructions": None,
        "rvas": {k: hex(v) for k, v in rvas.items()},
        "verification": {},
        "status": "FAILED",
    }
    return entry


def auto_targets_from_dynsym(builds: Dict[str, Arm64Elf],
                             anchor: str) -> List[dict]:
    """Derives (name, rvas) pairs for symbols exported by EVERY build."""
    out = []
    for tid, mangled in TARGET_SYMBOLS.items():
        rvas: Dict[str, int] = {}
        for bname, elfobj in builds.items():
            hit = elfobj.find_symbol(mangled)
            if hit and hit[0]:
                rvas[bname] = hit[0]
        if len(rvas) == len(builds):
            out.append({"id": tid, "mangled": mangled, "rvas": rvas,
                        "evidence": f"dynsym export in all builds ({mangled})"})
        elif rvas:
            print(f"[gen] {tid}: dynsym export not in every build "
                  f"({list(rvas)}); needs manual targets")
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binaries", nargs="+", required=True,
                    help="paths in form VERSION=path (anchor first)")
    ap.add_argument("--anchor", required=True, help="anchor version, e.g. 1.26.66.1")
    ap.add_argument("--from-dynsym", action="store_true")
    ap.add_argument("--from-targets", default=None)
    ap.add_argument("--out", default="research/signatures.json")
    args = ap.parse_args()

    builds: Dict[str, Arm64Elf] = {}
    for spec in args.binaries:
        if "=" not in spec:
            raise SystemExit(f"bad --binaries spec: {spec}")
        version, path = spec.split("=", 1)
        builds[version] = Arm64Elf(path)

    targets: List[dict] = []
    if args.from_dynsym:
        targets.extend(auto_targets_from_dynsym(builds, args.anchor))
    if args.from_targets:
        manual = json.loads(Path(args.from_targets).read_text())
        for t in manual.get("targets", []):
            targets.append(t)
    if not targets:
        print("[gen] no targets — nothing to do")

    entries = []
    for t in targets:
        print(f"\n[gen] {t['id']} rvas={t['rvas']}")
        entry = generate_for_target(t["id"], builds, t["rvas"], args.anchor)
        entry["name"] = t.get("name", t["id"])
        entry["mangled"] = t.get("mangled", "")
        entry["evidence"] = t.get("evidence", "")
        entries.append(entry)
        status = entry.get("status")
        print(f"[gen] {t['id']}: {status}"
              + (f" pattern_len={entry['pattern'].count(' ') + 1}" if entry.get("pattern") else ""))

    out_path = Path(args.out)
    doc = {}
    if out_path.exists():
        try:
            doc = json.loads(out_path.read_text())
        except Exception:
            doc = {}
    existing = {e["id"]: e for e in doc.get("signatures", [])}
    for e in entries:
        existing[e["id"]] = e
    doc["signatures"] = list(existing.values())
    doc["builds"] = sorted(builds.keys())
    doc["anchor"] = args.anchor
    all_ok = all(e.get("status") == "VERIFIED" for e in doc["signatures"]) \
        if doc["signatures"] else False
    doc["status"] = "VERIFIED" if all_ok else "PENDING_RE_ANALYSIS"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, indent=2))
    print(f"\n[gen] wrote {out_path} (status={doc['status']})")


if __name__ == "__main__":
    main()
