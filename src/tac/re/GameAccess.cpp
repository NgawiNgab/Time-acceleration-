#include "tac/re/GameAccess.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "tac/re/Logger.h"
#include "timeaccel/re/Signatures.hpp"
#include "tac/re/SignatureTable.inc"

#if defined(__ANDROID__) || defined(TAC_HAVE_DLSYM)
#include <dlfcn.h>
#define TAC_HAS_DLSYM 1
#else
#define TAC_HAS_DLSYM 0
#endif

namespace tac::re {

namespace {

struct DataRange {
    std::uintptr_t start{};
    std::uintptr_t end{};
};

// Non-executable mappings of the module (rodata + data) — needed for the RTTI
// string/pointer walk, which runs against relocated memory at runtime.
std::size_t findDataRanges(const char *name, DataRange *out,
                           std::size_t maxRanges) {
    if (out == nullptr || maxRanges == 0) return 0;
    std::size_t count = 0;
    FILE *f = std::fopen("/proc/self/maps", "rt");
    if (f == nullptr) return 0;
    char line[1024];
    while (std::fgets(line, sizeof(line), f) != nullptr) {
        if (std::strstr(line, name) == nullptr) continue;
        char *endp = nullptr;
        const std::uintptr_t start = std::strtoull(line, &endp, 16);
        if (endp == nullptr || *endp != '-') continue;
        const std::uintptr_t end = std::strtoull(endp + 1, &endp, 16);
        if (end <= start) continue;
        if (endp + 4 >= line + sizeof(line)) continue;
        const char permsExec = endp[3];
        if (permsExec == 'x') continue; // skip r-x ranges
        const char permsRead = endp[1];
        if (permsRead != 'r') continue; // skip --x / --- mappings
        if (count < maxRanges) {
            out[count].start = start;
            out[count].end = end;
        }
        ++count;
        if (count >= maxRanges) break;
    }
    std::fclose(f);
    return count;
}

std::size_t scanDataRanges(const DataRange *ranges, std::size_t count,
                           const std::uint8_t *bytes, const std::uint8_t *mask,
                           std::size_t len, std::uintptr_t *firstHit) {
    std::size_t total = 0;
    for (std::size_t r = 0; r < count; ++r) {
        MemoryRange mr{ranges[r].start, ranges[r].end};
        std::uintptr_t hits[4];
        const std::size_t n = scanRange(mr, bytes, mask, len, hits, 4);
        if (n > 0 && firstHit != nullptr && total == 0) *firstHit = hits[0];
        total += n;
    }
    return total;
}

/** Finds a NUL-terminated ASCII string's address inside the module data. */
std::uintptr_t findDataString(const char *moduleName, const char *needle) {
    DataRange ranges[16];
    const std::size_t n = findDataRanges(moduleName, ranges, 16);
    if (n == 0) return 0;
    const std::size_t len = std::strlen(needle);
    for (std::size_t r = 0; r < n; ++r) {
        const auto *p = reinterpret_cast<const std::uint8_t *>(ranges[r].start);
        const std::size_t size = ranges[r].end - ranges[r].start;
        if (size < len + 1) continue;
        for (std::size_t i = 0; i + len < size; ++i) {
            if (p[i] == static_cast<std::uint8_t>(needle[0]) &&
                std::memcmp(p + i, needle, len) == 0 && p[i + len] == 0) {
                return ranges[r].start + i;
            }
        }
    }
    return 0;
}

/** Counts qwords equal to `value` inside the data ranges; stores first hit. */
std::size_t findDataQword(const char *moduleName, std::uintptr_t value,
                          std::uintptr_t *firstHit) {
    DataRange ranges[16];
    const std::size_t n = findDataRanges(moduleName, ranges, 16);
    if (n == 0) return 0;
    std::uint8_t bytes[8];
    std::uint8_t mask[8];
    for (std::size_t i = 0; i < 8; ++i) {
        bytes[i] = static_cast<std::uint8_t>((value >> (8 * i)) & 0xFF);
        mask[i] = 0xFF;
    }
    return scanDataRanges(ranges, n, bytes, mask, 8, firstHit);
}

/**
 * @brief RTTI walk: "11ServerLevel" (_ZTS) -> _ZTI (points at _ZTS) -> vtable
 *        typeinfo slot (points at _ZTI) -> vptr address point.
 *
 * Runtime memory already contains relocated pointers, so the two qword scans
 * below find the typeinfo object and the vtable that references it.
 */
std::uintptr_t findServerLevelVptr(const char *moduleName) {
    // "_ZTS11ServerLevel" storage holds the mangled-name payload string
    // ("11ServerLevel") followed by NUL.
    const std::uintptr_t zts = findDataString(moduleName, "11ServerLevel");
    if (zts == 0) {
        logWarn("RTTI: _ZTS11ServerLevel string not found");
        return 0;
    }
    logInfo("RTTI: _ZTS11ServerLevel at 0x%lx", (unsigned long)zts);

    std::uintptr_t ztiSlot = 0;
    const std::size_t ztiRefs = findDataQword(moduleName, zts, &ztiSlot);
    if (ztiRefs == 0) {
        logWarn("RTTI: no pointer to _ZTS11ServerLevel (typeinfo)");
        return 0;
    }
    const std::uintptr_t zti = ztiSlot - 8; // _ZTI = { vptr, name_ptr }
    logInfo("RTTI: _ZTI11ServerLevel at 0x%lx (%zu refs)", (unsigned long)zti,
            ztiRefs);

    std::uintptr_t vtiSlot = 0;
    const std::size_t vtRefs = findDataQword(moduleName, zti, &vtiSlot);
    if (vtRefs == 0) {
        logWarn("RTTI: no vtable references _ZTI11ServerLevel");
        return 0;
    }
    // First _ZTV slot layout: [+0] offset-to-top, [+8] &_ZTI, [+16] fns.
    // Objects store the address point _ZTV+16 == (slot holding &_ZTI) + 8.
    const std::uintptr_t vptr = vtiSlot + 8;
    logInfo("RTTI: ServerLevel vptr 0x%lx (%zu vtable refs)",
            (unsigned long)vptr, vtRefs);
    return vptr;
}

bool addrInExecRanges(const char *moduleName, std::uintptr_t addr) {
    if (addr == 0) return false;
    MemoryRange ranges[8];
    const std::size_t n = findExecRanges(moduleName, ranges, 8);
    for (std::size_t i = 0; i < n; ++i) {
        if (addr >= ranges[i].start && addr < ranges[i].end) return true;
    }
    return false;
}

/** dlsym-first resolution, validated to lie inside the module's code. */
void *resolveViaDlsym(const char *mangled, const char *moduleName,
                      std::uintptr_t base) {
#if TAC_HAS_DLSYM
    if (mangled == nullptr || mangled[0] == '\0') return nullptr;
    void *p = dlsym(RTLD_DEFAULT, mangled);
    if (p == nullptr) return nullptr;
    const auto addr = reinterpret_cast<std::uintptr_t>(p);
    // The symbol must live inside the game module (never any other lib).
    if (addrInExecRanges(moduleName, addr) ||
        (base != 0 && addr >= base && addr - base < 0x20000000ull)) {
        return p;
    }
    logWarn("dlsym(%s) -> 0x%lx outside %s; rejecting", mangled,
            (unsigned long)addr, moduleName);
    return nullptr;
#else
    (void)mangled;
    (void)moduleName;
    (void)base;
    return nullptr;
#endif
}

/** AOB resolution: scan, require exactly one match, return absolute address. */
void *resolveViaAob(const char *moduleName, std::string_view pattern,
                    const char *name) {
    std::uintptr_t hit = 0;
    const std::size_t matches = scanPattern(moduleName, pattern, &hit);
    if (matches != 1) {
        logWarn("AOB %s: %zu matches (need exactly 1)", name, matches);
        return nullptr;
    }
    return reinterpret_cast<void *>(hit);
}

} // namespace

bool resolveGameApi(TimeApi &api) {
    api = TimeApi{};

    constexpr const char *kLib = "libminecraftpe.so";
    api.base = findModuleBase(kLib);
    if (api.base == 0) {
        logError("libminecraftpe.so not found in /proc/self/maps");
        return false;
    }
    logInfo("libminecraftpe.so base = 0x%lx", (unsigned long)api.base);

    // ---- per-signature resolution (dlsym first, AOB fallback) --------------
    auto resolveOne = [&](SignatureId id) -> void * {
        const SignatureDefinition &def = kSignatureDefinitions[static_cast<std::size_t>(id)];
        void *p = resolveViaDlsym(def.mangled.data(), kLib, api.base);
        if (p != nullptr) {
            logInfo("resolved %s via dlsym (%s) at 0x%lx", def.name.data(),
                    def.mangled.data(), (unsigned long)p);
            return p;
        }
        p = resolveViaAob(kLib, def.pattern, def.name.data());
        if (p != nullptr) {
            logInfo("resolved %s via AOB at 0x%lx", def.name.data(),
                    (unsigned long)p);
        }
        return p;
    };

    void *levelTick = resolveOne(SignatureId::LevelTick);
    void *serverLevelTick = resolveOne(SignatureId::ServerLevelTick);
    api.getTime = resolveOne(SignatureId::LevelGetTime);
    api.setTime = resolveOne(SignatureId::LevelSetTime);

    // Prefer the inherently-authoritative ServerLevel::tick; fall back to
    // Level::tick + RTTI guard. Never hook both (double application).
    if (serverLevelTick != nullptr) {
        api.hookTarget = serverLevelTick;
        api.hookIsServerLevel = true;
    } else if (levelTick != nullptr) {
        api.hookTarget = levelTick;
        api.hookIsServerLevel = false;
    } else {
        logError("no tick anchor resolved (Level::tick & ServerLevel::tick)");
        return false;
    }

    if (api.getTime == nullptr || api.setTime == nullptr) {
        logError("time getters/setters unresolved (getTime=%p setTime=%p)",
                 api.getTime, api.setTime);
        return false;
    }

    // RTTI anchor for the authoritative-context guard.
    api.serverLevelVptr =
        reinterpret_cast<void *>(findServerLevelVptr(kLib));
    if (api.serverLevelVptr == nullptr && !api.hookIsServerLevel) {
        logError("no ServerLevel RTTI anchor and hooking Level::tick — "
                 "refusing to bind (cannot distinguish authoritative side)");
        return false;
    }
    if (api.serverLevelVptr == nullptr) {
        logWarn("RTTI anchor missing; trusting ServerLevel::tick hook target");
    }

    logInfo("TimeApi ready: hook=%s at 0x%lx getTime=0x%lx setTime=0x%lx",
            hookTargetName(api), (unsigned long)api.hookTarget,
            (unsigned long)api.getTime, (unsigned long)api.setTime);
    return true;
}

bool isAuthoritativeServerLevel(const TimeApi &api, const void *level) {
    if (level == nullptr) return false;
    if (api.hookIsServerLevel) {
        // Hooking ServerLevel::tick: this pointer is already authoritative;
        // vptr check when the anchor exists (cheap, defense in depth).
        if (api.serverLevelVptr == nullptr) return true;
        const void *vptr = *static_cast<const void *const *>(level);
        return vptr == api.serverLevelVptr;
    }
    // Hooking Level::tick: require the RTTI anchor to prove ServerLevel.
    if (api.serverLevelVptr == nullptr) return false;
    const void *vptr = *static_cast<const void *const *>(level);
    return vptr == api.serverLevelVptr;
}

const char *hookTargetName(const TimeApi &api) {
    return api.hookIsServerLevel ? "ServerLevel::tick" : "Level::tick";
}

} // namespace tac::re
