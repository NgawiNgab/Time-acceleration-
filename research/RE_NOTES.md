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

- `Resolver.cpp` — `/proc/self/maps` module base + r-x range enumeration +
  masked AOB scan (identical semantics to the Python verifier; runtime memory
  has relocated pointers, file scan applies RELATIVE relocs — both match).
- `GameAccess.cpp` — dlsym-first (validated to live inside the game module),
  AOB fallback (exactly-one-match required), RTTI walk for the ServerLevel
  vptr, fail-safe binding.
- `Hooks.cpp` — `pl::memory::hook` detour on the tick; consumes the tick plan
  (`AcceleratorCore`, atomics) on the game thread; applies
  `setTime(getTime() + plan)` with int32-safe clamping; guards: null level,
  non-`ServerLevel` (remote sessions), zero-plan fast path.

## 5. Evidence log

- (pending CI run #1) dynsym export status of the target symbols on both
  builds — will be recorded here verbatim.
- (pending) RTTI survey + vtable slot correspondence for
  `Level`/`ServerLevel`/`Dimension`.
- (pending) verified signature table (`research/signatures.json` status flips
  to `VERIFIED` only when every entry yields exactly one unique match per
  build).
