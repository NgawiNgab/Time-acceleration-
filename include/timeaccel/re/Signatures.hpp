#pragma once

/**
 * @file Signatures.hpp
 * @brief Anchor table for 1.26.6x cross-version resolution.
 *
 * SSOT: research/signatures.json. This header is REGENERATED from the JSON by
 * scripts/re/gen_header.py (the CI re-analysis job regenerates + verifies it
 * against 1.26.66.1 and 1.26.60.4 before anything ships).
 *
 * Anchor kinds (derived from the 2026-12-06 static analysis of the real
 * libminecraftpe.so builds, see research/RE_NOTES.md):
 *   - rti_slot  : Itanium RTTI vtable slot — the resolver walks
 *                 _ZTS<Class> -> _ZTI<Class> -> _ZTV<Class> and takes the
 *                 function pointer at the recorded slot (address point + 8*slot).
 *                 Slot indices were proven against the LeviLamina ILevel
 *                 interface ordering AND empirically (caller chains).
 *   - aob       : IDA-style byte pattern; every PC-relative immediate is
 *                 masked; MUST yield exactly one unique match per build.
 *   - data      : byte pattern located in a non-executable mapping (RTTI
 *                 payload strings).
 *
 * Resolution order at runtime (see re/GameAccess.cpp):
 *   1. dlsym(RTLD_DEFAULT, mangled) — when the build exports the symbol,
 *   2. rti_slot walk (relocated memory holds real pointers),
 *   3. AOB scan of libminecraftpe.so executable ranges.
 * Any anchor that does not resolve uniquely leaves the mod inert (fail-safe,
 * never guesses).
 */

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace tac::re {

enum class SignatureId : std::uint16_t {
    LevelTick,             ///< virtual void Level::tick() — ILevel vtable slot 121
    LevelGetCurrentTick,   ///< virtual Tick const& Level::getCurrentTick() — slot 81
    ServerLevelRtti,       ///< _ZTS11ServerLevel payload string locator
    LevelDataIncrementTime,///< LevelData::mTime++ (int64, +0x2f0) — build-family guard
    LevelDataSetTime64,    ///< LevelData::mTime = x1 (int64 setter)
    LevelDataGetTimeRef,   ///< &LevelData::mTime (Tick const& getter tail)
    Count,
};

inline constexpr std::size_t SignatureCount = static_cast<std::size_t>(SignatureId::Count);

struct SignatureDefinition {
    SignatureId id;
    std::string_view name;    ///< human name for logs
    std::string_view mangled; ///< optional dlsym-first mangled name ("" = none)
    std::string_view rtiName; ///< rti_slot kind: class name inside _ZTS<Class>
    std::uint16_t vtableSlot; ///< rti_slot kind: slot index from the address point
    std::string_view pattern; ///< aob/data kind: "AA BB ? CC ..." ("" = none)
};

/**
 * @brief Parses an IDA-style pattern into (bytes, mask) — '?' sets mask byte 0.
 *        Returns false on malformed input (odd hex, bad chars, empty).
 */
bool parsePattern(std::string_view pattern, std::uint8_t *outBytes,
                  std::uint8_t *outMask, std::size_t maxLen, std::size_t &outLen);

} // namespace tac::re
