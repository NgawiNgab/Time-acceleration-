#include "tac/re/Resolver.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "timeaccel/re/Signatures.hpp"
#include "tac/re/Logger.h"

namespace tac::re {

std::uintptr_t findModuleBase(const char *name) {
    FILE *f = std::fopen("/proc/self/maps", "rt");
    if (f == nullptr) return 0;

    char line[1024];
    while (std::fgets(line, sizeof(line), f) != nullptr) {
        if (std::strstr(line, name) != nullptr) {
            // strtoull stops at the '-' of the range token.
            const std::uintptr_t base = std::strtoull(line, nullptr, 16);
            if (base != 0) {
                std::fclose(f);
                return base;
            }
            // keep scanning (a stale mapping matched first)
        }
    }
    std::fclose(f);
    return 0;
}

std::size_t findExecRanges(const char *name, MemoryRange *out,
                           std::size_t maxRanges) {
    if (out == nullptr || maxRanges == 0) return 0;
    std::size_t count = 0;
    FILE *f = std::fopen("/proc/self/maps", "rt");
    if (f == nullptr) return 0;

    char line[1024];
    while (std::fgets(line, sizeof(line), f) != nullptr) {
        if (std::strstr(line, name) == nullptr) continue;
        // Format: start-end perms offset dev inode pathname
        char *endp = nullptr;
        const std::uintptr_t start = std::strtoull(line, &endp, 16);
        if (endp == nullptr || *endp != '-') continue;
        const std::uintptr_t end = std::strtoull(endp + 1, &endp, 16);
        if (end <= start) continue;
        // perms: rwxp — executable check at offset 3 (after "r" and "-").
        if (endp == nullptr || endp + 4 >= line + sizeof(line)) continue;
        const char permsExec = endp[3];
        if (permsExec != 'x') continue;
        if (count < maxRanges) {
            out[count].start = start;
            out[count].end = end;
        }
        ++count; // counts even beyond maxRanges so callers detect truncation
        if (count >= maxRanges) break;
    }
    std::fclose(f);
    return count > maxRanges ? maxRanges : count;
}

std::size_t scanRange(MemoryRange range, const std::uint8_t *bytes,
                      const std::uint8_t *mask, std::size_t len,
                      std::uintptr_t *hits, std::size_t maxHits) {
    if (bytes == nullptr || mask == nullptr || len == 0) return 0;
    const std::uint8_t *region =
        reinterpret_cast<const std::uint8_t *>(range.start);
    const std::size_t regionSize = range.end - range.start;
    if (regionSize < len) return 0;

    std::size_t matchCount = 0;
    const std::size_t last = regionSize - len;
    for (std::size_t i = 0; i <= last; ++i) {
        bool ok = true;
        for (std::size_t j = 0; j < len; ++j) {
            const std::uint8_t m = mask[j];
            if ((region[i + j] & m) != (bytes[j] & m)) {
                ok = false;
                break;
            }
        }
        if (ok) {
            if (matchCount < maxHits && hits != nullptr) {
                hits[matchCount] = range.start + i;
            }
            ++matchCount;
            if (matchCount > 4096) break; // absurd; avoid pathological scans
        }
    }
    return matchCount;
}

std::size_t scanPattern(const char *moduleName, std::string_view pattern,
                        std::uintptr_t *firstHit) {
    std::uint8_t bytes[256];
    std::uint8_t mask[256];
    std::size_t len = 0;
    if (!parsePattern(pattern, bytes, mask, sizeof(bytes), len)) {
        logError("invalid pattern for %s", moduleName);
        return 0;
    }

    MemoryRange ranges[8];
    const std::size_t rangeCount = findExecRanges(moduleName, ranges, 8);
    if (rangeCount == 0) {
        logWarn("no executable ranges for %s", moduleName);
        return 0;
    }

    std::size_t total = 0;
    for (std::size_t r = 0; r < rangeCount; ++r) {
        std::uintptr_t hits[4];
        const std::size_t n = scanRange(ranges[r], bytes, mask, len, hits, 4);
        if (n > 0 && firstHit != nullptr && total == 0) *firstHit = hits[0];
        total += n;
    }
    return total;
}

bool verifyBytes(std::uintptr_t addr, const std::uint8_t *expected,
                 std::size_t len) {
    const auto *live = reinterpret_cast<const std::uint8_t *>(addr);
    return std::memcmp(live, expected, len) == 0;
}

} // namespace tac::re
