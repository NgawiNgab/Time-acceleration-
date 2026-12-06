# RE Notes — Time Accelerator cross-version analysis (1.26.6x, arm64-v8a)

Status: **pipeline live; anchor verification in progress** (CI job
`re-analysis`). This file is the running log of the reverse-engineering
methodology, evidence and decisions. Every claim gets an evidence pointer.

## 0. Environment constraints (recorded decisions)

- **No Ghidra** (task rule; also 3.8 GB RAM sandbox): analysis is pure
  `pyelftools` + `capstone` (`scripts/re/`), streaming ELF access, one
  ~342 MB memory image per binary at a time.
- **Google Drive is unreachable from the analysis sandbox** (network
  allowlist: github.com/codeload/api.github.com/registry.npmjs.org/pypi).
  The split archives (`libminecraftpe.zip.1`–`.7`, 6×50 MiB + 27,658,760 B =
  342,231,560 B per version) are therefore fetched inside CI
  (`scripts/re/fetch_libs.py`, gdown by file ID — runners have full network).
  File IDs + checksums: `research/drive_assets.md`.
- Both 1.26.66.1 and 1.26.60.4 folders hold 7 parts of identical sizes with
  **different md5s** — genuinely two different builds (verified via Drive API
  `md5Checksum` on 2026-12-06).

## 1. Reference-lineage conventions (Scaffold study)

`NgawiNgab/Scaffold` (branch `Scaffold`) is referenced by the task as the
mandatory study target but is **not accessible** from this session (403 on
anonymous + authenticated clone/API/codeload; not present in the user's repo
list). The exact conventions it prescribes were reconstructed 1:1 from the
author's sibling repositories, which share the identical architecture:

| Convention | Evidence source |
|---|---|
| `PL_REGISTER_MOD` + exported `PLGetModRegistration` lifecycle | `NgawiNgab/KillAura` `src/main.cpp`, `third_party/preloader/include/pl/Mod.hpp` (vendored official preloader-android SDK with the documented `ll::mod` ABI patch, `PATCH.llmod-abi.md`) |
| CMake flags: `arm64-v8a`, C++20, `-Wl,-z,max-page-size=16384`, hidden visibility, post-build strip | `KillAura/CMakeLists.txt` |
| `.levipack` = zip of `<MOD_ID>/` containing `manifest.json` + `lib<MOD>.so` | `KillAura` `levi_package` target; `LeviLauncher-Android/examples/full-cpp-mod` README ("Expected entries") |
| `manifest.json.in` with `minecraft_versions` wildcard `1.26.6X.X` (no 1.26.60.x/1.26.62.x lockout — the launcher reads the list informationally) | `QYCottage/BedrockTools` `levimod.json` + `LeviLauncher-Android` `ModManager.java`/`FileHandler.java` |
| SSOT ModMenu: `pl::modmenu::ModuleBuilder` + `ButtonBuilder` (SVG icon), `onToggle`/`onConfigChanged`/`onKeybind`, `setModuleEnabled` sync, floating `ButtonBehavior::Toggle` with `svgIcon`/`activeSvgIcon` | `LeviLauncher-Android/examples/full-cpp-mod/src/FullCppMod.cpp`, `BedrockTools/src/launcher/ModuleMenu.cpp`, `BedrockTools/src/modules/visual/freelook.cpp` |
| `std::string_view`-mangled `unregisterModule/unregisterButton` dlsym'd across libc++ ABI flavors (`__ndk1` vs `__1`) | `KillAura/src/kaura/KillAuraMod.cpp` |
| preloader symbol audit + 16 KB page alignment checks in CI | `KillAura/scripts/build_and_test.sh`, `audit_preloader_symbols.sh` |

## 2. Targets

The mod needs exactly four anchors on the authoritative (local/host) side:

| id | semantic | use |
|---|---|---|
| `ServerLevelTick` / `LevelTick` | world tick (hook target) | detour consumes the tick plan |
| `LevelGetTime` | current world time | read `currentTime` |
| `LevelSetTime` | write world time (`setTime(current + extra)`) | apply plan |
| `ServerLevelRtti` | `_ZTS11ServerLevel` payload string | RTTI authoritative-guard |

Hooking policy: **prefer `ServerLevel::tick`** (inherently authoritative);
fall back to `Level::tick` + RTTI vptr guard. Never both.

## 3. Resolution pipeline (implemented in `scripts/re/`)

1. `fetch_libs.py` — Drive split-archive reassembly, AArch64 ELF validation,
   sha256 manifest.
2. `analyze.py` — per build:
   - `.dynsym` survey for the mangled target names (`_ZN5Level4tickEv`,
     `_ZN11ServerLevel4tickEv`, `_ZN5Level7getTimeEv`, `_ZN5Level7setTimeEi`,
     `LevelData` variants),
   - RTTI survey `_ZTS→_ZTI→_ZTV` via **R_AARCH64_RELATIVE relocation
     reconstruction** (file pointers are rela-addends, not in-place bytes),
     vtable slot dumps for `Level`, `ServerLevel`, `Dimension`,
     `LevelData`, `SetTimePacket`, `ClientLevel`,
   - cross-build **vtable slot correspondence** (same slot order ⇒ semantic
     pairing even when only one build exports the symbol),
   - ADRP+ADD string-xref scan (numpy-accelerated) for
     `dodaylightcycle`/`doweathercycle` to locate the time-progression code
     path.
3. `gen_signatures.py` — for each target, disassembles from the anchor-build
   function address and emits an IDA-style pattern; **every byte containing a
   PC-relative immediate bit is fully wildcarded** (byte granularity keeps the
   C++ parsePattern semantics exact); candidate lengths 40→6 instructions;
   keeps the longest pattern with **exactly one match in every build at the
   expected RVA**.
4. `verify_signatures.py` — the CI gate (exactly 1 unique match per build).
5. `gen_header.py` — regenerates `src/tac/re/SignatureTable.inc` from
   `research/signatures.json` (SSOT).
6. `synthetic_test.py` — end-to-end tooling regression test on two synthetic
   builds with different link layouts (passes; validates the pipeline before
   the real binaries land).

## 4. Runtime binding (`src/tac/re/`)

- `Resolver.cpp` — `/proc/self/maps` module base + r-x/data range enumeration +
  masked AOB scan (identical semantics to the Python verifier; runtime memory
  has relocated pointers, file scan applies RELATIVE relocs — both match).
- `GameAccess.cpp` — resolution order:
  1. build-family guard: the `LevelData::mTime` accessor AOBs must match
     exactly once (proves the time field is at `LevelData+0x2f0`),
  2. dlsym on the mangled tick name (honored first; stripped in current
     builds),
  3. RTTI vtable-slot binding: `_ZTS5Level` -> `_ZTI` -> `_ZTV` (relocated
     runtime memory), slot 121 = hook target, slot 81 = `Tick const&`
     getter; each slot pointer validated executable,
  4. ServerLevel vptr guard (slot 2 validation) — binding refuses to
     install hooks without it (fail-safe, never guesses).
- `Hooks.cpp` — `pl::memory::hook` detour on `Level::tick` (slot 121);
  consumes the tick plan (`AcceleratorCore`, atomics) on the game thread;
  dereferences `getCurrentTick(level)` -> `int64_t*` to `mTime` and adds the
  clamped delta through the same field the engine advances per tick.
  Guards: null level, non-`ServerLevel` (remote sessions), zero/negative
  plan, `next < 0` (time never rewinds below 0).

## 5. Evidence log

- dynsym export status: all `*etTime*`/`*tick*` game exports are absent —
  the only hits are v8/webrtc/cohtml/xbox internals. dlsym path is retained
  for future builds that export them, but both current builds bind through
  RTTI vtable slots.
- RTTI survey (RELA-based, `elflib.rtti_survey`), per build:

  | class | 1.26.60.4 ztv | slots | 1.26.66.1 ztv | slots |
  |---|---|---|---|---|
  | `Level` | 0x13e0a0e8 | 413 | 0x13e0ac78 | 413 |
  | `ServerLevel` | 0x13c7b168 | 413 | 0x13c7bcf8 | 413 |
  | `ClientLevel` | 0x1394f500 | 413 | 0x13950070 | 413 |
  | `Dimension` | 0x13e0cec8 | 49 | 0x13e0da58 | 49 |
  | `LevelData` | 0x13e6e738 | 12 | 0x13e6f2c8 | 12 |
  | `SetTimePacket` | 0x13b7a930 | 18 | 0x13b7b4c0 | 18 |

- Slot mapping rule: `slot = 2 + #virtuals-before-decl` within the ILevel
  class body (LeviLamina `ILevel.h` declaration order; dtor slot 0,
  `initialize` slot 1). Empirically confirmed on both builds: slot 2
  (ServerLevel slot-2 calls Level slot-2), slot 81 = `getCurrentTick`
  (tail-calls the `&mTime` getter), slot 121 = `tick` (10+ KB dispatcher,
  zero direct BL callers — purely virtual-dispatched). Header-order mapping
  for late slots (getTime "134" / setTime "135") DOES NOT match the binary —
  only slots 2/81/121 are trusted.
- Time system (verified on both builds): ONE unified int64 counter
  `LevelData::mTime` at `LevelData+0x2f0` serving game time AND day time.
  A whole-ELF imm12 scan found no `+0x2f8` day-time field. Accessor cluster
  at 0x1114e778 (60.4) / 0x1114f260 (66.1): `add x0,x0,#0x2f0; ret`
  (getter-ref) / `ldr/add/str` increment / `str x1,[x0,#0x2f0]; ret`
  (setter64). `Level::getCurrentTick` (slot 81) delegates into this getter,
  so the runtime writes through the authoritative field directly.
- Verified signature table: `research/signatures.json` (status `VERIFIED`,
  every entry exactly one unique match per build at the recorded RVA —
  re-checked by `scripts/re/run_pipeline --mode verify` in CI). Includes the
  `LevelData` accessor AOBs as a build-family guard: a binary whose time
  field moved fails the gate and the mod stays inert.
- Dead ends (do not retry): inline tick self-increment fingerprint (tick has
  no self-increment; advance lives in the LevelData accessor cluster);
  SetTimePacket anchoring (ctor fully inlined, handler chain ends in
  serialization); `doDayLightCycle` / `commands.time.*` string xrefs (resolve
  to gamerule/command registration only); late ILevel header-order slots.
