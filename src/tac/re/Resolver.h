#pragma once

// Runtime memory utilities for the RE binding layer:
//   - /proc/self/maps module base lookup (same approach as the LeviLauncher
//     ecosystem mods),
//   - executable-range enumeration for AOB scanning,
//   - an IDA-style wildcard byte-pattern scanner ("AA BB ? CC"),
//   - in-memory byte verification before any hook installation.

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace tac::re {

struct MemoryRange {
    std::uintptr_t start{};
    std::uintptr_t end{}; // exclusive
};

/** Returns the load base of the module whose path contains `name`, or 0. */
std::uintptr_t findModuleBase(const char *name);

/** Fills `out` with the executable (r-x) mappings of the module and returns
 *  the count written (at most maxRanges). */
std::size_t findExecRanges(const char *name, MemoryRange *out,
                           std::size_t maxRanges);

/**
 * @brief Scans `range` for `pattern` using `mask` (mask byte 0 = wildcard).
 *        Stores every match offset in `hits` (up to maxHits) and returns the
 *        total number of matches found (may exceed maxHits — used to detect
 *        ambiguity).
 */
std::size_t scanRange(MemoryRange range, const std::uint8_t *bytes,
                      const std::uint8_t *mask, std::size_t len,
                      std::uintptr_t *hits, std::size_t maxHits);

/**
 * @brief Convenience: scans all executable ranges of `moduleName` for a
 *        pattern string ("AA BB ? CC ..."). Returns match count; first hit
 *        (absolute address) in `firstHit` when non-null and count >= 1.
 */
std::size_t scanPattern(const char *moduleName, std::string_view pattern,
                        std::uintptr_t *firstHit = nullptr);

/** Verifies the first `len` bytes at `addr` equal `expected` (no wildcards). */
bool verifyBytes(std::uintptr_t addr, const std::uint8_t *expected,
                 std::size_t len);

} // namespace tac::re
