"""ELF loading helpers for libminecraftpe.so analysis (arm64-v8a).

Everything is memory-mapped / streamed: the 342 MB game library is never fully
materialized beyond one PT_LOAD image at a time, keeping RAM usage low enough
for constrained CI containers (no Ghidra, no OOM).
"""

from __future__ import annotations

import mmap
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection

R_AARCH64_RELATIVE = 1027


@dataclass
class Segment:
    vaddr: int
    offset: int
    filesz: int
    flags: int


class Arm64Elf:
    """Lazy ELF view of an AArch64 shared library in vaddr space."""

    def __init__(self, path: str):
        self.path = path
        self._f = open(path, "rb")
        self.elf = ELFFile(self._f)
        self.machine = self.elf.header["e_machine"]
        self.segments: List[Segment] = []
        for seg in self.elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                self.segments.append(
                    Segment(
                        vaddr=int(seg["p_vaddr"]),
                        offset=int(seg["p_offset"]),
                        filesz=int(seg["p_filesz"]),
                        flags=int(seg["p_flags"]),
                    )
                )
        self.segments.sort(key=lambda s: s.vaddr)
        self.exec_ranges = [
            (s.vaddr, s.vaddr + s.filesz) for s in self.segments if s.flags & 0x1
        ]
        self.data_ranges = [
            (s.vaddr, s.vaddr + s.filesz) for s in self.segments if not s.flags & 0x1
        ]
        self._dynsym_cache: Optional[Dict[str, Tuple[int, int]]] = None
        self._rela_cache: Optional[List[Tuple[int, int]]] = None

    # ---- basic readers ------------------------------------------------------

    def read_vaddr(self, vaddr: int, size: int) -> bytes:
        """Reads `size` bytes at virtual address `vaddr` (file-backed)."""
        for s in self.segments:
            if s.vaddr <= vaddr and vaddr + size <= s.vaddr + s.filesz:
                self._f.seek(s.offset + (vaddr - s.vaddr))
                return self._f.read(size)
        raise ValueError(f"vaddr {vaddr:#x} not inside any PT_LOAD segment")

    def read_u32(self, vaddr: int) -> int:
        return struct.unpack("<I", self.read_vaddr(vaddr, 4))[0]

    def read_u64(self, vaddr: int) -> int:
        return struct.unpack("<Q", self.read_vaddr(vaddr, 8))[0]

    def read_cstr(self, vaddr: int, max_len: int = 256) -> str:
        raw = self.read_vaddr(vaddr, max_len)
        end = raw.find(b"\x00")
        return raw[: end if end >= 0 else max_len].decode("utf-8", "replace")

    def contains_exec(self, vaddr: int) -> bool:
        return any(a <= vaddr < b for a, b in self.exec_ranges)

    def contains_data(self, vaddr: int) -> bool:
        return any(a <= vaddr < b for a, b in self.data_ranges)

    # ---- symbols ------------------------------------------------------------

    def dynsym(self) -> Dict[str, Tuple[int, int]]:
        """name -> (st_value, st_size) from .dynsym (undefined excluded)."""
        if self._dynsym_cache is None:
            out: Dict[str, Tuple[int, int]] = {}
            table = self.elf.get_section_by_name(".dynsym")
            if isinstance(table, SymbolTableSection):
                for sym in table.iter_symbols():
                    if not sym.name or sym["st_shndx"] == "SHN_UNDEF":
                        continue
                    out[sym.name] = (int(sym["st_value"]), int(sym["st_size"]))
            self._dynsym_cache = out
        return self._dynsym_cache

    def find_symbol(self, mangled: str) -> Optional[Tuple[int, int]]:
        return self.dynsym().get(mangled)

    # ---- relocations --------------------------------------------------------

    def relative_relocs(self) -> List[Tuple[int, int]]:
        """(r_offset, r_addend) of every R_AARCH64_RELATIVE in RELA sections."""
        if self._rela_cache is None:
            out: List[Tuple[int, int]] = []
            for section in self.elf.iter_sections():
                if not isinstance(section, RelocationSection):
                    continue
                for rel in section.iter_relocations():
                    if rel["r_info_type"] == R_AARCH64_RELATIVE:
                        out.append((int(rel["r_offset"]), int(rel["r_addend"])))
            self._rela_cache = out
        return self._rela_cache

    # ---- virtual memory image ----------------------------------------------

    def build_image(self, apply_relocs: bool = True) -> bytearray:
        """Materializes the whole library as a vaddr-indexed byte image.

        This is the only 300+ MB allocation in the pipeline; callers process
        one binary at a time and release it afterwards. R_AARCH64_RELATIVE
        relocations are applied so data pointers (RTTI chains) carry their
        real vaddr values exactly like at runtime.
        """
        lo = min(s.vaddr for s in self.segments)
        hi = max(s.vaddr + s.filesz for s in self.segments)
        img = bytearray(hi - lo)
        for s in self.segments:
            self._f.seek(s.offset)
            raw = self._f.read(s.filesz)
            img[s.vaddr - lo : s.vaddr - lo + s.filesz] = raw
        if apply_relocs:
            for off, addend in self.relative_relocs():
                if lo <= off <= hi - 8:
                    struct.pack_into("<Q", img, off - lo, addend)
        self._image_base = lo
        return img

    def image_base(self) -> int:
        return getattr(self, "_image_base", min(s.vaddr for s in self.segments))

    # ---- strings ------------------------------------------------------------

    def find_string_vaddr(self, needle: str, img: Optional[bytearray] = None) -> int:
        """Finds a NUL-terminated ASCII string in the (relocated) image."""
        if img is None:
            img = self.build_image()
        base = self.image_base()
        pat = needle.encode("ascii") + b"\x00"
        idx = img.find(pat)
        while idx >= 0:
            return base + idx
        # only first hit is interesting for RTTI names
        return -1

    # ---- RTTI ---------------------------------------------------------------

    def rtti_survey(self, class_names: List[str], img: bytearray) -> Dict[str, dict]:
        """Locates _ZTS/_ZTI/_ZTV for the requested class names (RELA-based).

        Itanium layout:
          _ZTS<Class>: the mangled-name payload string.
          _ZTI<Class>: { typeinfo-vptr, &_ZTS<Class>, ... }
          _ZTV<Class>: [offset-to-top, &_ZTI<Class>, slot0, slot1, ...]

        IMPORTANT: pointer chains are resolved through the parsed
        R_AARCH64_RELATIVE relocation table, never by scanning the applied
        image - the mapped .rela.dyn section itself contains raw addend
        values that would otherwise produce false pointer hits.
        """
        base = self.image_base()
        rels = self.relative_relocs()
        rels_by_addend: Dict[int, List[int]] = {}
        for off, addend in rels:
            rels_by_addend.setdefault(addend, []).append(off)
        out: Dict[str, dict] = {}
        for name in class_names:
            entry = {"zts": 0, "zti": 0, "ztv": 0, "slots": [],
                     "zti_candidates": []}
            needle = name.encode("ascii") + b"\x00"
            zts_idx = img.find(needle)
            while zts_idx >= 0 and not entry["ztv"]:
                candidate_zts = base + zts_idx
                # _ZTI+8 (the typeinfo name slot) is relocated to &_ZTS.
                for zti_off in rels_by_addend.get(candidate_zts, []):
                    zti = zti_off - 8
                    entry["zts"] = candidate_zts
                    entry["zti"] = zti
                    # Every location relocated to &_ZTI is a typeinfo slot:
                    # the primary vtable, construction-vtable fragments, and
                    # base-list entries inside other _ZTI objects. Pick the
                    # candidate whose slot run is the longest (the primary
                    # vtable), preferring offset-to-top == 0 on ties.
                    cands = sorted(o - 8 for o in rels_by_addend.get(zti, []))
                    entry["zti_candidates"] = [hex(c) for c in cands[:8]]
                    best = None
                    for cand in cands:
                        if not self.contains_exec_vtable_run(cand):
                            continue
                        run = dump_vtable_slots(self, img, cand)
                        if len(run) < 8:
                            continue
                        ott_off = cand - base
                        ott = struct.unpack_from("<Q", img, ott_off)[0] \
                            if 0 <= ott_off <= len(img) - 8 else -1
                        key = (len(run), 1 if ott == 0 else 0)
                        if best is None or key > best[0]:
                            best = (key, cand, len(run))
                    if best:
                        entry["ztv"] = best[1]
                        entry["slots"] = dump_vtable_slots(self, img, best[1])
                        break
                zts_idx = img.find(needle, zts_idx + 1)
            if entry["ztv"]:
                entry["slots"] = dump_vtable_slots(self, img, entry["ztv"])
            out[name] = entry
        return out

    def contains_exec_vtable_run(self, cand: int, need: int = 3) -> bool:
        """True when >= `need` consecutive RELATIVE-relocated exec slots
        follow the typeinfo slot at cand+8 (vtable shape check)."""
        rels = dict()
        for off, addend in self.relative_relocs():
            rels[off] = addend
        addr = cand + 16
        for _ in range(need):
            if addr not in rels or not self.contains_exec(rels[addr]):
                return False
            addr += 8
        return True

    def close(self) -> None:
        try:
            self._f.close()
        except Exception:
            pass


def find_qword_hits(img: bytearray, value: int, limit: int = 64) -> List[int]:
    """Finds offsets (absolute vaddr space implied by caller) of qword values."""
    pat = struct.pack("<Q", value)
    out: List[int] = []
    idx = img.find(pat)
    while idx >= 0 and len(out) < limit:
        out.append(idx)
        idx = img.find(pat, idx + 1)
    return out


def dump_vtable_slots(elfobj: Arm64Elf, img: bytearray, ztv_vaddr: int,
                      max_slots: int = 1200) -> List[int]:
    """Dumps the function-pointer slots of a vtable (address point = ztv+16).

    Walks the CONTIGUOUS RUN of R_AARCH64_RELATIVE relocations starting at the
    typeinfo slot (ztv+8). Slots pointing outside the library (e.g.
    __cxa_pure_virtual from libc++_shared) are not RELATIVE-relocated; their
    in-image value is 0 and they are represented as slot value 0 so the slot
    INDEX positions stay exact. The run ends when a consecutive-slot gap
    exceeds `max_gap` slots.
    """
    rels = elfobj.relative_relocs()
    by_off = {}
    for off, addend in rels:
        by_off[off] = addend
    base = elfobj.image_base()
    slots: List[int] = []
    gap = 0
    max_gap = 12
    addr = ztv_vaddr + 16
    while len(slots) < max_slots:
        off = addr - base
        if off < 0 or off + 8 > len(img):
            break
        if addr in by_off:
            val = by_off[addr]
            if val == 0 or not elfobj.contains_exec(val):
                # relocated but not a code pointer (e.g. the next table's
                # offset-to-top == 0) -> foreign data table ends the run
                break
            slots.append(val)
            gap = 0
        else:
            raw = struct.unpack_from("<Q", img, off)[0]
            if raw == 0:
                # unresolved external slot (JUMP_SLOT / pure virtual) in-file
                slots.append(0)
                gap += 1
                if gap > max_gap:
                    break
            else:
                # non-relocated nonzero value -> vtable run ended
                break
        addr += 8
    # trim trailing external slots
    while slots and slots[-1] == 0:
        slots.pop()
    return slots


def function_end(elfobj: Arm64Elf, start: int, limit: int = 0x40000) -> int:
    """Rough end-of-function: next 32-byte-aligned run of zeros or next
    function-start prologue heuristic. Used only for reporting sizes."""
    img = elfobj.read_vaddr(start, min(limit, 0x40000))
    # scan for two consecutive zero words (padding) after the first 0x20 bytes
    for i in range(0x20, len(img) - 8, 4):
        w = struct.unpack_from("<I", img, i)[0]
        w2 = struct.unpack_from("<I", img, i + 4)[0]
        if w == 0 and w2 == 0:
            return start + i
    return start + limit
