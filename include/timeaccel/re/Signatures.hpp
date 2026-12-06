#pragma once

/**
 * @file Signatures.hpp
 * @brief AOB signature table for 1.26.6x cross-version resolution.
 *
 * SSOT: research/signatures.json. This header is REGENERATED from the JSON by
 * scripts/gen_header.py (CI re-analysis job regenerates + verifies it against
 * both 1.26.66.1 and 1.26.60.4). Patterns use IDA-style hex bytes with '?'
 * wildcards; every PC-relative immediate (ADRP, LDR literal, ADD page offset,
 * BL, B, CBZ/TBZ) is masked so the same pattern hits any 1.26.6x build.
 *
 * Resolution order at runtime (see re/Signatures.cpp):
 *   1. dlsym(RTLD_DEFAULT, mangled) — works when the build exports symbols.
 *   2. AOB scan of libminecraftpe.so executable ranges.
 * A pattern MUST yield exactly one match; zero or multiple matches leave the
 * target unresolved and the mod degrades gracefully (fail-safe, no hooks).
 */

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace tac::re {

enum class SignatureId : std::uint16_t {
    LevelTick,        ///< virtual void Level::tick()
    ServerLevelTick,  ///< virtual void ServerLevel::tick() (authoritative side)
    LevelGetTime,     ///< Level::getTime / time read used by the tick path
    LevelSetTime,     ///< Level::setTime(int) / time write used by the tick path
    ServerLevelRtti,  ///< _ZTS11ServerLevel typeinfo-name string locator
    Count,
};

inline constexpr std::size_t SignatureCount = static_cast<std::size_t>(SignatureId::Count);

struct SignatureDefinition {
    SignatureId id;
    std::string_view name;   ///< human name for logs
    std::string_view mangled; ///< optional dlsym-first mangled name ("" = none)
    std::string_view pattern; ///< IDA-style: "AA BB ? CC ..."
};

/**
 * @brief Parses an IDA-style pattern into (bytes, mask) — '?' sets mask byte 0.
 *        Returns false on malformed input (odd hex, bad chars, empty).
 */
bool parsePattern(std::string_view pattern, std::uint8_t *outBytes,
                  std::uint8_t *outMask, std::size_t maxLen, std::size_t &outLen);

} // namespace tac::re
