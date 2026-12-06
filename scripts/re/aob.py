"""AOB signature generation, scanning and cross-build verification.

Patterns are IDA-style strings ("AA BB ? CC ..."). Every PC-relative immediate
is masked with a '?' wildcard — ADRP, ADR, LDR (literal & offset), ADD/SUB
(immediate), BL, B, B.cond, CBZ/CBNZ, TBZ/TBNZ — so the same pattern matches
any 1.26.6x build regardless of link layout. No raw hex addresses are ever
embedded in a pattern.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

import capstone as cs

try:  # capstone 5.x
    from capstone import aarch64 as _a64
except ImportError:  # capstone 4.x fallback
    from capstone import arm64 as _a64

_OP_IMM = getattr(_a64, "AARCH64_OP_IMM", getattr(_a64, "ARM64_OP_IMM", 2))
_OP_MEM = getattr(_a64, "AARCH64_OP_MEM", getattr(_a64, "ARM64_OP_MEM", 3))

_MD = cs.Cs(cs.CS_ARCH_ARM64, cs.CS_MODE_LITTLE_ENDIAN)
_MD.detail = True


# ---- keep-mask table (1 = byte kept literal, 0 = wildcard '?') --------------
# Expressed as 32-bit keep masks over the little-endian instruction word.

_KEEP_ALL = 0xFFFFFFFF

def word_keep_mask(mnemonic: str, has_imm_operand: bool,
                   has_mem_disp: bool) -> int:
    """Returns the 32-bit keep-mask for one instruction word."""
    m = mnemonic  # e.g. "adrp", "b.eq", "ldr", "add"
    base = m.split(".")[0]
    if base == "adrp" or base == "adr":
        # ADRP: op(31) 10000(28:24) immlo(30:29) immhi(23:5) Rd(4:0)
        return 0x9F00001F
    if base == "bl" or base == "b":
        if "." in m:
            # B.cond: 0101010 0(24) imm19(23:5) cond(3:0)
            return 0xFF00000F
        # B/BL: opcode(31:26) imm26(25:0)
        return 0xFC000000
    if base in ("cbz", "cbnz"):
        # sf 011010 op imm19 Rt
        return 0xFF00001F
    if base in ("tbz", "tbnz"):
        # wildcard bit-index + imm14 window; keep opcode class + Rt
        return 0xFF00001F
    if base in ("ldr", "ldur", "str", "stur", "ldrb", "ldrsb", "ldrh",
                "ldrs", "ldrd", "strb", "strh", "ldrsb"):
        if has_imm_operand:
            # literal load: opc(31:30) 011 V 00 imm19(23:5) Rt
            return 0xFFC0001F
        if has_mem_disp:
            # unsigned imm12 / unscaled imm9 offset: mask bits 10..21 (+22 sh)
            return 0xFFC003FF
        return _KEEP_ALL
    if base in ("add", "adds", "sub", "subs"):
        if has_imm_operand:
            # sf op S 100010 sh(22) imm12(21:10) Rn Rd
            return 0xFFC003FF
        return _KEEP_ALL
    return _KEEP_ALL


@dataclass
class Pattern:
    words: List[int]      # RAW instruction words (unmasked)
    keeps: List[int]      # 32-bit keep masks (bit=1: kept, bit=0: wildcard)
    length: int           # byte length (multiple of 4)

    def byte_mask(self, word_index: int, byte_index: int) -> int:
        """Per-byte mask with BYTE granularity: a byte is either fully kept
        (0xFF) or fully wildcarded (0x00). Bytes containing a mix of kept and
        masked bits are wildcarded so the IDA byte format stays exact."""
        keep = (self.keeps[word_index] >> (8 * byte_index)) & 0xFF
        return 0xFF if keep == 0xFF else 0x00

    def byte_value(self, word_index: int, byte_index: int) -> int:
        return (self.words[word_index] >> (8 * byte_index)) & 0xFF

    def to_ida_string(self) -> str:
        out = []
        for wi in range(len(self.words)):
            for bi in range(4):
                if self.byte_mask(wi, bi) == 0:
                    out.append("?")
                else:
                    out.append(f"{self.byte_value(wi, bi):02X}")
        return " ".join(out)

    def bytes_and_mask(self) -> Tuple[bytes, bytes]:
        b = bytearray()
        m = bytearray()
        for wi in range(len(self.words)):
            for bi in range(4):
                b.append(self.byte_value(wi, bi))
                m.append(self.byte_mask(wi, bi))
        return bytes(b), bytes(m)


def disassemble(elfobj, vaddr: int, size: int) -> List[object]:
    data = elfobj.read_vaddr(vaddr, size)
    return list(_MD.disasm(data, vaddr))


def build_pattern(elfobj, vaddr: int, num_instructions: int) -> Optional[Pattern]:
    """Builds a masked pattern from the first `num_instructions` instructions."""
    insns = disassemble(elfobj, vaddr, num_instructions * 4 + 8)
    if len(insns) < num_instructions:
        return None
    words: List[int] = []
    keeps: List[int] = []
    for insn in insns[:num_instructions]:
        raw = struct.unpack("<I", insn.bytes[:4])[0]
        has_imm = any(o.type == _OP_IMM for o in insn.operands)
        has_disp = any(o.type == _OP_MEM and o.mem.disp != 0
                       for o in insn.operands)
        keep = word_keep_mask(insn.mnemonic, has_imm, has_disp)
        words.append(raw)
        keeps.append(keep)
    return Pattern(words=words, keeps=keeps,
                   length=num_instructions * 4)


# ---- scanning ----------------------------------------------------------------

def pattern_to_bytes(pattern: Pattern) -> Tuple[bytes, bytes]:
    return pattern.bytes_and_mask()


def ida_pattern_to_bytes(pattern_str: str) -> Tuple[bytes, bytes]:
    """Converts an IDA-style string ("AA BB ? CC") to (bytes, mask)."""
    pb = bytearray()
    pm = bytearray()
    for tok in pattern_str.split():
        if tok in ("?", "??"):
            pb.append(0)
            pm.append(0)
        else:
            pb.append(int(tok, 16))
            pm.append(0xFF)
    pad = (-len(pb)) % 4
    pb += b"\x00" * pad
    pm += b"\x00" * pad
    return bytes(pb), bytes(pm)


def _longest_literal_run(pb: bytes, pm: bytes) -> Tuple[int, int]:
    """(byte_offset, byte_len) of the longest fully-literal byte run."""
    best_i, best_len, cur_i, cur_len = 0, 0, 0, 0
    for i, k in enumerate(pm):
        if k == 0xFF:
            cur_len += 1
            if cur_len > best_len:
                best_i, best_len = i - cur_len + 1, cur_len
        else:
            cur_i, cur_len = i + 1, 0
    return best_i, best_len


def scan_image(img: bytearray, base: int, pb: bytes, pm: bytes,
               length: int, limit: int = 64) -> List[int]:
    """Returns vaddrs of every masked match, via a literal anchor run."""
    if length == 0 or len(pb) < length:
        return []
    anchor_i, anchor_len = _longest_literal_run(pb, pm)
    if anchor_len == 0:
        # fully masked pattern — brute force (avoid in practice)
        hits = []
        for off in range(0, len(img) - length):
            ok = True
            for j in range(length):
                if pm[j] and img[off + j] != pb[j]:
                    ok = False
                    break
            if ok:
                hits.append(base + off)
                if len(hits) >= limit:
                    break
        return hits
    anchor = pb[anchor_i:anchor_i + anchor_len]
    hits: List[int] = []
    idx = img.find(anchor)
    while idx >= 0:
        start = idx - anchor_i
        if start >= 0 and start + length <= len(img):
            ok = True
            for j in range(length):
                if pm[j] and img[start + j] != pb[j]:
                    ok = False
                    break
            if ok:
                hits.append(base + start)
                if len(hits) >= limit:
                    break
        idx = img.find(anchor, idx + 1)
    return hits


def scan_exec_ranges(elfobj, pattern_str: str, limit: int = 64) -> List[int]:
    """Scans the executable PT_LOAD ranges for an IDA-style pattern string."""
    pb, pm = ida_pattern_to_bytes(pattern_str)
    img = elfobj.build_image()
    base = elfobj.image_base()
    hits: List[int] = []
    for lo, hi in elfobj.exec_ranges:
        hits.extend(scan_image(img[lo - base:hi - base], lo, pb, pm, len(pb),
                               limit))
        if len(hits) > limit:
            break
    return hits


# ---- verification ------------------------------------------------------------

def verify_pattern(elfobj, pattern: Pattern, expected_vaddr: Optional[int] = None,
                   scan_data: bool = False) -> dict:
    """Verifies a generated Pattern against one binary.

    Returns {'matches': n, 'first': vaddr, 'at_expected': bool}.
    The gate requires exactly 1 match, located at the expected address.
    """
    pb, pm = pattern_to_bytes(pattern)
    return verify_bytes_pattern(elfobj, pb, pm, expected_vaddr, scan_data)


def verify_bytes_pattern(elfobj, pb: bytes, pm: bytes,
                         expected_vaddr: Optional[int] = None,
                         scan_data: bool = False) -> dict:
    img = elfobj.build_image()
    base = elfobj.image_base()
    hits: List[int] = []
    for lo, hi in elfobj.exec_ranges:
        hits.extend(scan_image(img[lo - base:hi - base], lo, pb, pm, len(pb),
                               limit=64))
        if len(hits) > 64:
            break
    if scan_data and len(hits) == 0:
        for lo, hi in elfobj.data_ranges:
            hits.extend(scan_image(img[lo - base:hi - base], lo, pb, pm,
                                   len(pb), limit=64))
    result = {
        "matches": len(hits),
        "first": hits[0] if hits else None,
        "at_expected": None,
    }
    if expected_vaddr is not None:
        result["at_expected"] = bool(hits) and hits[0] == expected_vaddr
        result["expected"] = expected_vaddr
    return result
