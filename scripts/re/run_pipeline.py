"""CI orchestrator for the lightweight RE pipeline.

Modes:
  fetch     — download + reassemble + extract both anchor builds (gdown).
  analyze   — full static-analysis report (RTTI, vtable pairing, xrefs).
  generate  — auto-generate signatures from dynsym exports, cross-verify,
              regenerate SignatureTable.inc.
  verify    — the gate: verify the committed research/signatures.json against
              the binaries (exactly one match per build at the recorded RVA).

The sandbox cannot reach Google Drive (network allowlist), so `fetch` runs in
GitHub Actions where the network is unrestricted.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .fetch_libs import DRIVE_PARTS, fetch_version
from .elflib import Arm64Elf
from . import analyze as analyze_mod
from . import gen_signatures
from . import gen_header
from .verify_signatures import verify as verify_signatures_fn


def ensure_fetched(work: Path, versions: list) -> dict:
    fetched_path = work / "fetched.json"
    if fetched_path.exists():
        doc = json.loads(fetched_path.read_text())
        if all(v in doc and Path(doc[v]["path"]).exists() for v in versions):
            return doc
    results = {}
    for v in versions:
        results[v] = fetch_version(v, DRIVE_PARTS[v], work)
    fetched_path.write_text(json.dumps(results, indent=2))
    return results


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", required=True,
                    choices=["fetch", "analyze", "generate", "verify"])
    ap.add_argument("--work", default="build/re")
    ap.add_argument("--signatures", default="research/signatures.json")
    ap.add_argument("--classes", default=",".join(analyze_mod.DEFAULT_CLASSES))
    ap.add_argument("--strings", default=",".join(analyze_mod.XREF_STRINGS_DEFAULT))
    args = ap.parse_args()

    work = Path(args.work)
    versions = sorted(DRIVE_PARTS.keys())

    # Wrap the whole orchestration so that *any* fatal error surfaces as a
    # ::error:: workflow annotation with the tail of the traceback (GH log
    # blobs are frequently unreachable from sandboxed tooling; annotations
    # come through the check-run API instead).
    try:
        _dispatch(args, work, versions)
    except SystemExit:
        raise
    except Exception:
        import traceback

        tb = traceback.format_exc()
        print(tb)
        lines = tb.strip().splitlines()
        tail = lines[-6:]
        for line in tail:
            print(f"::error::re-pipeline: {line[:400]}")
        sys.exit(1)


def _dispatch(args, work, versions) -> None:

    if args.mode == "fetch":
        print(json.dumps(ensure_fetched(work, versions), indent=2))
        return

    fetched = ensure_fetched(work, versions)
    binaries = [fetched[v]["path"] for v in versions]

    if args.mode == "analyze":
        classes = [c for c in args.classes.split(",") if c]
        strings = [s for s in args.strings.split(",") if s]
        results = []
        for path in binaries:
            results.append(analyze_mod.analyze_binary(path, classes, strings))
        if len(results) == 2:
            print()
            print(analyze_mod.slot_correspondence(
                results[0]["rtti"], results[1]["rtti"],
                results[0]["name"], results[1]["name"]))
        (work / "analysis.json").write_text(json.dumps(results, indent=2))
        return

    if args.mode == "generate":
        builds = {v: Arm64Elf(fetched[v]["path"]) for v in versions}
        targets = gen_signatures.auto_targets_from_dynsym(builds, versions[0])
        if not targets:
            print("::notice::no target symbol is dynsym-exported in every "
                  "build — signatures must be derived from RTTI/xref targets "
                  "(see analysis.json)")
        entries = []
        for t in targets:
            print(f"\n[gen] {t['id']} rvas={t['rvas']}")
            entry = gen_signatures.generate_for_target(
                t["id"], builds, t["rvas"], versions[0])
            entry["name"] = t.get("name", t["id"])
            entry["mangled"] = t.get("mangled", "")
            entry["evidence"] = t.get("evidence", "")
            entries.append(entry)
        doc = json.loads(Path(args.signatures).read_text()) \
            if Path(args.signatures).exists() else {}
        existing = {e["id"]: e for e in doc.get("signatures", [])}
        for e in entries:
            existing[e["id"]] = e
        doc["signatures"] = list(existing.values())
        doc["builds"] = versions
        doc["anchor"] = versions[0]
        doc["status"] = ("VERIFIED" if doc["signatures"] and
                         all(e.get("status") == "VERIFIED"
                             for e in doc["signatures"])
                         else "PENDING_RE_ANALYSIS")
        Path(args.signatures).write_text(json.dumps(doc, indent=2))
        print(f"[generate] status={doc['status']}")
        gen_header.main()
        return

    if args.mode == "verify":
        doc = json.loads(Path(args.signatures).read_text())
        builds = {v: Arm64Elf(fetched[v]["path"]) for v in versions}
        ok = verify_signatures_fn(doc, builds)
        print("\nVERIFIED" if ok else "\nVERIFICATION FAILED")
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
