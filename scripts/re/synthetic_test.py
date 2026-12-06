"""Synthetic AArch64 ELF builder + end-to-end RE pipeline test.

Generates two small fake "game builds" with the same instruction SHAPE but
different link layouts (different function addresses, different ADRP/BL
immediates) — exactly the 1.26.66.1 vs 1.26.60.4 relationship. Then asserts:

  1. dynsym resolution finds the mangled symbols in both builds,
  2. the RTTI survey reconstructs _ZTS/_ZTI/_ZTV chains from RELATIVE
     relocations and dumps correct vtable slots,
  3. ONE AOB pattern generated from build A's Level::tick matches EXACTLY
     once in BOTH builds, at each build's own function address,
  4. the IDA-style pattern string round-trips through JSON -> generated
     SignatureTable.inc.

This is the local/CI stand-in for the real binary pipeline: it validates the
tooling itself (no Ghidra, minimal RAM) before the game libs are analyzed.
"""

from __future__ import annotations

import json
import struct
import sys
import tempfile
from pathlib import Path

R_AARCH64_RELATIVE = 1027
EM_AARCH64 = 183
TEXT_VADDR = 0x0
DATA_VADDR = 0x30000

# ---- instruction encoders ----------------------------------------------------


def stp_x29_x30_pre(imm7: int) -> int:
    return (0xA9800000 | ((imm7 & 0x7F) << 12) | (30 << 5) | 29) & 0xFFFFFFFF


def ldp_x29_x30_post(imm7: int) -> int:
    return (0xA8C00000 | ((imm7 & 0x7F) << 12) | (30 << 5) | 29) & 0xFFFFFFFF


def adrp(rd: int, pc: int, target: int) -> int:
    page = (target & ~0xFFF) - (pc & ~0xFFF)
    imm = page >> 12
    assert -(1 << 20) <= imm < (1 << 20), "adrp range"
    imm &= (1 << 21) - 1
    return (0x90000000 | ((imm & 3) << 29) | ((imm >> 14) << 5) | rd) & 0xFFFFFFFF


def ldr_w(rt: int, rn: int, imm12: int) -> int:
    return (0xB9400000 | ((imm12 // 4) << 10) | (rn << 5) | rt) & 0xFFFFFFFF


def str_w(rt: int, rn: int, imm12: int) -> int:
    return (0xB9000000 | ((imm12 // 4) << 10) | (rn << 5) | rt) & 0xFFFFFFFF


def add_imm(rd: int, rn: int, imm12: int, sf: int = 1) -> int:
    return ((sf << 31) | 0x11000000 | (imm12 << 10) | (rn << 5) | rd) & 0xFFFFFFFF


def bl(pc: int, target: int) -> int:
    off = target - pc
    assert -(1 << 27) <= off < (1 << 27), "bl range"
    return (0x94000000 | ((off >> 2) & 0x3FFFFFF)) & 0xFFFFFFFF


def ret() -> int:
    return 0xD65F03C0


def nop() -> int:
    return 0xD503201F


# ---- fake build layout -------------------------------------------------------


def build_fake_build(out: Path, fn_tick: int, fn_get: int, fn_set: int,
                     g_time: int, add_imm_value: int) -> None:
    """One fake build; function addresses differ per build (link layout)."""
    assert TEXT_VADDR <= fn_tick < fn_get < fn_set

    # Level::tick-like function: prologue + adrp/ldr/add/str + bl + epilogue.
    insns = [
        stp_x29_x30_pre(0x20),
        adrp(8, fn_tick + 4, g_time),
        ldr_w(9, 8, g_time & 0xFFF),
        add_imm(9, 9, add_imm_value, sf=0),
        str_w(9, 8, g_time & 0xFFF),
        bl(fn_tick + 20, fn_get),
        nop(),
        ldp_x29_x30_post(0x20),
        ret(),
    ]
    text = bytearray(TEXT_SIZE)
    # filler "functions" first (unique bytes per build), then real functions
    # overwrite their own regions.
    for i in range(0x80, TEXT_SIZE - 8, 4):
        struct.pack_into("<I", text, i, 0x10000000 | ((i // 4) & 0xFFFF))
    off = fn_tick - TEXT_VADDR
    for i, w in enumerate(insns):
        struct.pack_into("<I", text, off + i * 4, w)
    off_get = fn_get - TEXT_VADDR
    off_set = fn_set - TEXT_VADDR
    struct.pack_into("<I", text, off_get, ldr_w(0, 0, 0x10))
    struct.pack_into("<I", text, off_get + 4, ret())   # getTime -> w0
    struct.pack_into("<I", text, off_set, str_w(1, 0, 0x10))
    struct.pack_into("<I", text, off_set + 4, ret())   # setTime(this,int)

    # ---- data: RTTI + vtable + g_time -----------------------------------
    zts = DATA_VADDR + 0x100
    zti = DATA_VADDR + 0x120
    ztv = DATA_VADDR + 0x140
    g_time_va = DATA_VADDR + 0x200

    data = bytearray(0x400)
    data[zts - DATA_VADDR: zts - DATA_VADDR + 7] = b"5Level\x00"
    struct.pack_into("<Q", data, zti - DATA_VADDR + 0, 0xABCDEF)   # typeinfo vptr (fake)
    struct.pack_into("<Q", data, zti - DATA_VADDR + 8, zts)        # &_ZTS
    struct.pack_into("<Q", data, ztv - DATA_VADDR + 0, 0)          # offset-to-top
    struct.pack_into("<Q", data, ztv - DATA_VADDR + 8, zti)        # &_ZTI
    struct.pack_into("<Q", data, ztv - DATA_VADDR + 16, fn_tick)   # slot0
    struct.pack_into("<Q", data, ztv - DATA_VADDR + 24, fn_get)    # slot1
    struct.pack_into("<Q", data, ztv - DATA_VADDR + 32, fn_set)    # slot2
    # Real vtables have many more slots; >= 8 exec slots are required for the
    # survey's primary-vtable selection (see rtti_survey).
    extra_slots = [fn_tick + 0x100, fn_tick + 0x140, fn_get + 0x40,
                   fn_set + 0x40, fn_tick + 0x200, fn_tick + 0x240,
                   fn_get + 0x80, fn_set + 0x80]
    for idx, target in enumerate(extra_slots, start=3):
        struct.pack_into("<Q", data, ztv - DATA_VADDR + 16 + 8 * idx, target)
    struct.pack_into("<I", data, g_time_va - DATA_VADDR, 24000)

    # RELATIVE relocations turn the in-file pointers into real vaddrs.
    relocs = [
        (zti + 0, 0xABCDEF),
        (zti + 8, zts),
        (ztv + 8, zti),
        (ztv + 16, fn_tick),
        (ztv + 24, fn_get),
        (ztv + 32, fn_set),
    ] + [(ztv + 16 + 8 * idx, target)
         for idx, target in enumerate(extra_slots, start=3)]
    rela_entry = struct.Struct("<QQq")
    rela = b"".join(rela_entry.pack(off, (1 << 32) | R_AARCH64_RELATIVE, add)
                    for off, add in relocs)

    dynstr = b"\x00"
    syms = []
    for name, value, size in [
        ("_ZN5Level4tickEv", fn_tick, 36),
        ("_ZN5Level7getTimeEv", fn_get, 8),
        ("_ZN5Level7setTimeEi", fn_set, 8),
    ]:
        syms.append((len(dynstr), value, size))
        dynstr += name.encode() + b"\x00"
    sym_entry = struct.Struct("<IBBHQQ")
    dynsym = b"".join(sym_entry.pack(n, (1 << 4) | 2, 0, 1, v, s)
                      for n, v, s in syms)

    rela_va = DATA_VADDR + 0x800
    dynsym_va = DATA_VADDR + 0xC00
    dynstr_va = DATA_VADDR + 0xE00

    data_blob = bytearray(0x2000)
    for va, blob in ((DATA_VADDR, bytes(data[:0x400])), (rela_va, rela),
                     (dynsym_va, dynsym), (dynstr_va, dynstr)):
        data_blob[va - DATA_VADDR: va - DATA_VADDR + len(blob)] = blob

    # ---- ELF: ehdr | phdrs | text | data_blob | shstrtab | shdrs ----------
    ehsize, phentsize, phnum, shentsize = 64, 56, 2, 64
    text_off = ehsize + phentsize * phnum
    data_off = text_off + len(text)

    shstrtab_idx = 5  # null, .text, .data.rel.ro, .rela.dyn, .dynsym, .dynstr,
                      # .shstrtab -> idx 6
    sections = [
        (".text", 1, 0x1 | 0x4, TEXT_VADDR, text_off, len(text), 0, 0, 1, 0),
        (".data.rel.ro", 1, 0x2 | 0x3, DATA_VADDR, data_off, len(data_blob),
         0, 0, 16, 0),
        (".rela.dyn", 4, 0x2, rela_va, data_off + rela_va - DATA_VADDR,
         len(rela), 4, 0, 8, 24),
        (".dynsym", 2, 0x2, dynsym_va, data_off + dynsym_va - DATA_VADDR,
         len(dynsym), 5, 1, 8, 24),
        (".dynstr", 3, 0x3, dynstr_va, data_off + dynstr_va - DATA_VADDR,
         len(dynstr), 0, 0, 1, 0),
    ]
    shstrtab_pos = data_off + len(data_blob)
    shstr = bytearray(b"\x00")
    name_off = {}
    for nm, *_ in sections:
        name_off[nm] = len(shstr)
        shstr += nm.encode() + b"\x00"
    name_off[".shstrtab"] = len(shstr)
    shstr += b".shstrtab\x00"
    shoff = shstrtab_pos + len(shstr)

    shdrs = bytearray()
    shdrs += struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    for nm, sh_type, flags, addr, off_, size, link, info, align, entsize \
            in sections:
        shdrs += struct.pack("<IIQQQQIIQQ", name_off[nm], sh_type, flags, addr,
                             off_, size, link, info, align, entsize)
    shdrs += struct.pack("<IIQQQQIIQQ", name_off[".shstrtab"], 3, 0, 0,
                         shstrtab_pos, len(shstr), 0, 0, 1, 0)

    ehdr = bytearray(struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8,
        3, EM_AARCH64, 1,
        0,                      # e_entry
        ehsize,                 # e_phoff
        shoff,                  # e_shoff
        0,
        ehsize, phentsize, phnum, shentsize, shnum_, shstrtab_idx,
    ) if False else bytearray(64))
    struct.pack_into("<16s", ehdr, 0, b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8)
    struct.pack_into("<H", ehdr, 16, 3)        # ET_DYN
    struct.pack_into("<H", ehdr, 18, EM_AARCH64)
    struct.pack_into("<I", ehdr, 20, 1)        # version
    struct.pack_into("<Q", ehdr, 24, 0)        # entry
    struct.pack_into("<Q", ehdr, 32, ehsize)   # phoff
    struct.pack_into("<Q", ehdr, 40, shoff)    # shoff
    struct.pack_into("<I", ehdr, 48, 0)        # flags
    struct.pack_into("<H", ehdr, 52, ehsize)
    struct.pack_into("<H", ehdr, 54, phentsize)
    struct.pack_into("<H", ehdr, 56, phnum)
    struct.pack_into("<H", ehdr, 58, shentsize)
    struct.pack_into("<H", ehdr, 60, 7)        # e_shnum: null + 5 secs + shstrtab
    struct.pack_into("<H", ehdr, 62, 6)        # e_shstrndx

    phdrs = bytearray()
    phdrs += struct.pack("<IIQQQQQQ", 1, 5, text_off, TEXT_VADDR, TEXT_VADDR,
                         len(text), len(text), 0x1000)
    phdrs += struct.pack("<IIQQQQQQ", 1, 6, data_off, DATA_VADDR, DATA_VADDR,
                         len(data_blob), len(data_blob), 0x1000)

    out.write_bytes(bytes(ehdr) + bytes(phdrs) + bytes(text) +
                    bytes(data_blob) + bytes(shstr) + bytes(shdrs))


TEXT_SIZE = 0x700


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="tac-synth-"))
    path_a = tmp / "1.26.66.1" / "libminecraftpe.so"
    path_b = tmp / "1.26.60.4" / "libminecraftpe.so"
    path_a.parent.mkdir(parents=True)
    path_b.parent.mkdir(parents=True)

    # Build A (anchor): one layout; build B: different layout + immediates.
    fn_tick_a, fn_get_a, fn_set_a = 0x50, 0x500, 0x530
    fn_tick_b, fn_get_b, fn_set_b = 0x90, 0x600, 0x630
    build_fake_build(path_a, fn_tick_a, fn_get_a, fn_set_a, 0x30200, 0x101)
    build_fake_build(path_b, fn_tick_b, fn_get_b, fn_set_b, 0x30600, 0x107)

    repo_root = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(repo_root))
    from scripts.re.elflib import Arm64Elf
    from scripts.re import aob
    from scripts.re import gen_header

    builds = {"1.26.66.1": Arm64Elf(str(path_a)),
              "1.26.60.4": Arm64Elf(str(path_b))}
    expected_tick = {"1.26.66.1": fn_tick_a, "1.26.60.4": fn_tick_b}

    failures = 0

    # 1. dynsym in both builds
    for name, elfobj in builds.items():
        hit = elfobj.find_symbol("_ZN5Level4tickEv")
        ok = hit is not None and hit[0] == expected_tick[name]
        print(f"[synth] dynsym {name}: _ZN5Level4tickEv -> "
              f"{hex(hit[0]) if hit else None} {'OK' if ok else 'FAIL'}")
        failures += 0 if ok else 1

    # 2. RTTI survey
    for name, elfobj in builds.items():
        img = elfobj.build_image()
        survey = elfobj.rtti_survey(["5Level"], img)
        info = survey["5Level"]
        ok = info["ztv"] != 0 and info["slots"][:1] == [expected_tick[name]]
        print(f"[synth] RTTI {name}: ztv={info['ztv']:#x} slots="
              f"{[hex(s) for s in info['slots'][:4]]} {'OK' if ok else 'FAIL'}")
        failures += 0 if ok else 1

    # 3. cross-build AOB: pattern from A must match exactly once in both.
    gen = aob.build_pattern(builds["1.26.66.1"], fn_tick_a, 8)
    assert gen is not None
    ida = gen.to_ida_string()
    print(f"[synth] pattern: '{ida}'")
    for name, elfobj in builds.items():
        pb, pm = aob.ida_pattern_to_bytes(ida)
        res = aob.verify_bytes_pattern(elfobj, pb, pm, expected_tick[name])
        ok = res["matches"] == 1 and res["at_expected"]
        print(f"[synth] AOB {name}: matches={res['matches']} "
              f"first={hex(res['first']) if res['first'] else None} "
              f"at_expected={res['at_expected']} {'OK' if ok else 'FAIL'}")
        failures += 0 if ok else 1

    # 4. JSON -> generated header round trip
    sig_doc = {
        "status": "VERIFIED",
        "anchor": "1.26.66.1",
        "builds": ["1.26.66.1", "1.26.60.4"],
        "signatures": [{
            "id": "LevelTick", "name": "Level::tick",
            "mangled": "_ZN5Level4tickEv",
            "pattern": ida,
            "num_instructions": 8,
            "rvas": {"1.26.66.1": hex(fn_tick_a), "1.26.60.4": hex(fn_tick_b)},
            "verification": {}, "status": "VERIFIED",
            "evidence": "synthetic test",
        }],
    }
    sig_path = tmp / "signatures.json"
    sig_path.write_text(json.dumps(sig_doc, indent=2))
    inc_out = tmp / "SignatureTable.inc"
    argv_backup = sys.argv
    sys.argv = ["gen_header", "--signatures", str(sig_path), "--out",
                str(inc_out)]
    gen_header.main()
    sys.argv = argv_backup
    header = inc_out.read_text()
    ok = ida in header and "VERIFIED" in header
    print(f"[synth] header regen: {'OK' if ok else 'FAIL'}")
    failures += 0 if ok else 1

    print("\nSYNTHETIC PIPELINE TEST "
          + ("PASSED" if failures == 0 else f"FAILED ({failures})"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
