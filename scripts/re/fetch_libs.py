"""Fetches libminecraftpe.so (arm64-v8a) for 1.26.66.1 and 1.26.60.4 from the
master Google Drive folder (https://drive.google.com/drive/folders/
1r_E45_Mta9l49b8hcOi-51CZ_PzrS0a0).

Each version folder holds libminecraftpe.zip.1 .. .7 (a 50 MiB split archive).
This script downloads the parts (gdown by file ID — CI runners have full
network access; the analysis sandbox does not), reassembles, extracts the
arm64-v8a libminecraftpe.so, and records its size + sha256 into a manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Dict, List

# Google Drive file IDs (verified via the Drive API listing on 2026-12-06).
DRIVE_PARTS: Dict[str, List[str]] = {
    "1.26.66.1": [
        "1nqCnhj2SXCLxGa6DNRBfUkLsYtPDh02-",
        "1DGsmUEszrtlXTbm8JMdqASWcdGdove4s",
        "1gDdiYj-AuMljvJyZ7iyaTflI3hLRBFxA",
        "1kU6_wiUXDxI4TyVS7OYNK0KxCFCtnutK",
        "1aE5gZ7at35oqwqYSXuB6GqyeYVo5N6HS",
        "1Jm42kkkcKrludNYmsvSIPKb4qvXvZTZ_",
        "1pGEZkBPcm7OFKV-WPBbVoLF0S1lD3mhR",
    ],
    "1.26.60.4": [
        "1EmEeAiyLobxKdH3lwsl0lMUhUoyRoh7U",
        "19Kgq8ARfxftPypTmkKlutN6j6za-jTN1",
        "1-468p4b8xuXEA3mJ3PKvrKsK4J771aL4",
        "1zg6BtlRu6te0PCJ8VFGm9Fn4GKPnr-lF",
        "1D4x-4_Z0oZnyI6WjIN-_aj2amqvO2Eap",
        "1PFijdHNQx1zxc7GRISj1ymrVMLUvknKe",
        "1kPh6Hl5PyXdFLrNuqoRCUkKfaCnS0wT9",
    ],
}

EM_AARCH64 = 183


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def gdown_fetch(file_id: str, out: Path) -> None:
    if out.exists() and out.stat().st_size > 0:
        print(f"[fetch] cached: {out.name}")
        return
    cmd = [sys.executable, "-m", "gdown", file_id, "-O", str(out)]
    print(f"[fetch] gdown {file_id} -> {out.name}")
    for attempt, backoff in enumerate((0, 10, 45), start=1):
        if backoff:
            import time

            time.sleep(backoff)
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode == 0 and out.exists() and out.stat().st_size > 0:
            return
        print(f"[fetch] attempt {attempt} failed:\n{r.stdout[-500:]}\n{r.stderr[-500:]}")
        out.unlink(missing_ok=True)
    raise RuntimeError(
        f"gdown failed for {file_id}: "
        f"stdout_tail={r.stdout[-400:]!r} stderr_tail={r.stderr[-400:]!r}")


def extract_aarch64_lib(zip_path: Path, out_dir: Path) -> Path:
    with zipfile.ZipFile(zip_path) as z:
        candidates = [
            n for n in z.namelist()
            if n.endswith("libminecraftpe.so") and "arm64" in n.lower()
        ]
        if not candidates:
            candidates = [n for n in z.namelist() if n.endswith("libminecraftpe.so")]
        if not candidates:
            raise RuntimeError(f"no libminecraftpe.so inside {zip_path.name}")
        chosen = candidates[0]
        out_dir.mkdir(parents=True, exist_ok=True)
        target = out_dir / "libminecraftpe.so"
        with z.open(chosen) as src, open(target, "wb") as dst:
            while True:
                chunk = src.read(1 << 22)
                if not chunk:
                    break
                dst.write(chunk)
    # validate ELF machine
    with open(target, "rb") as f:
        ident = f.read(20)
    assert ident[:4] == b"\x7fELF", "not an ELF"
    machine = int.from_bytes(ident[18:20], "little")
    assert machine == EM_AARCH64, f"not AArch64 (e_machine={machine})"
    return target


def fetch_version(version: str, parts: List[str], work: Path) -> dict:
    vdir = work / version
    vdir.mkdir(parents=True, exist_ok=True)
    part_paths: List[Path] = []
    for i, fid in enumerate(parts, start=1):
        p = vdir / f"libminecraftpe.zip.{i}"
        gdown_fetch(fid, p)
        part_paths.append(p)

    merged = vdir / "libminecraftpe.zip"
    if not merged.exists() or merged.stat().st_size == 0:
        print(f"[fetch] reassembling {len(part_paths)} parts -> {merged.name}")
        with open(merged, "wb") as out:
            for p in part_paths:
                with open(p, "rb") as src:
                    while True:
                        chunk = src.read(1 << 22)
                        if not chunk:
                            break
                        out.write(chunk)

    so_path = vdir / "libminecraftpe.so"
    if not so_path.exists():
        head = merged.read(8)
        if head[:4] == b"PK\x03\x04" or head[:2] == b"PK":
            so_path = extract_aarch64_lib(merged, vdir)
        elif head[:4] == b"\x7fELF":
            merged.replace(so_path)
        else:
            raise RuntimeError(
                f"{merged.name} is neither a zip nor an ELF (magic={head!r})")

    size = so_path.stat().st_size
    digest = sha256(so_path)
    info = {"version": version, "path": str(so_path), "size": size,
            "sha256": digest, "machine": "AArch64", "abi": "arm64-v8a"}
    (vdir / "manifest.json").write_text(json.dumps(info, indent=2))
    print(f"[fetch] {version}: {size} bytes sha256={digest}")
    return info


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default="build/re", help="download/work dir")
    ap.add_argument("--versions", nargs="*", default=sorted(DRIVE_PARTS))
    args = ap.parse_args()

    work = Path(args.work)
    results = {}
    for v in args.versions:
        results[v] = fetch_version(v, DRIVE_PARTS[v], work)
    (work / "fetched.json").write_text(json.dumps(results, indent=2))
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
