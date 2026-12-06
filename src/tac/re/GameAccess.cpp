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

/**
 * @brief Finds EVERY NUL-terminated occurrence of `needle` in the module's
 *        data mappings. Symbol-string tables may contain the same payload as
 *        a substring of "_ZTS5Level"/"_ZTV5Level" etc.; the caller validates
 *        each candidate through the pointer-chain walk.
 */
std::size_t findDataStringAll(const char *moduleName, const char *needle,
                              std::uintptr_t *out, std::size_t maxOut) {
    DataRange ranges[16];
    const std::size_t n = findDataRanges(moduleName, ranges, 16);
    if (n == 0) return 0;
    const std::size_t len = std::strlen(needle);
    std::size_t count = 0;
    for (std::size_t r = 0; r < n && count < maxOut; ++r) {
        const auto *p = reinterpret_cast<const std::uint8_t *>(ranges[r].start);
        const std::size_t size = ranges[r].end - ranges[r].start;
        if (size < len + 1) continue;
        for (std::size_t i = 0; i + len < size; ++i) {
            if (p[i] == static_cast<std::uint8_t>(needle[0]) &&
                std::memcmp(p + i, needle, len) == 0 && p[i + len] == 0) {
                out[count++] = ranges[r].start + i;
                i += len; // skip past this match
                if (count >= maxOut) break;
            }
        }
    }
    return count;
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
 * @brief RTTI walk: "<mangled payload>" (_ZTS) -> _ZTI (points at _ZTS) ->
 *        vtable typeinfo slot (points at _ZTI) -> vptr address point.
 *
 * Runtime memory already contains relocated pointers, so the two qword scans
 * below find the typeinfo object and the vtable that references it. The
 * payload string is the class name length-prefix as stored by the compiler,
 * e.g. "5Level", "11ServerLevel".
 */
bool addrInExecRanges(const char *moduleName, std::uintptr_t addr);

std::uintptr_t findClassVptr(const char *moduleName, const char *className,
                             std::size_t requiredSlot) {
    std::uintptr_t ztsCandidates[8] = {};
    const std::size_t nCands =
        findDataStringAll(moduleName, className, ztsCandidates, 8);
    if (nCands == 0) {
        logWarn("RTTI: _ZTS%s string not found", className);
        return 0;
    }
    for (std::size_t c = 0; c < nCands; ++c) {
        const std::uintptr_t zts = ztsCandidates[c];
        std::uintptr_t ztiSlot = 0;
        if (findDataQword(moduleName, zts, &ztiSlot) == 0) continue;
        const std::uintptr_t zti = ztiSlot - 8; // _ZTI = { vptr, name_ptr }
        std::uintptr_t vtiSlot = 0;
        if (findDataQword(moduleName, zti, &vtiSlot) == 0) continue;
        const std::uintptr_t vptr = vtiSlot + 8; // _ZTV+16 address point
        // Validate: the required slot must hold an executable pointer.
        const void *slotFn =
            *reinterpret_cast<const void *const *>(vptr + 8 * requiredSlot);
        if (!addrInExecRanges(moduleName,
                              reinterpret_cast<std::uintptr_t>(slotFn))) {
            logWarn("RTTI: %s candidate 0x%lx rejected (slot %zu not exec)",
                    className, (unsigned long)vptr, requiredSlot);
            continue;
        }
        logInfo("RTTI: _ZTS%s at 0x%lx, _ZTI at 0x%lx, vptr 0x%lx",
                className, (unsigned long)zts, (unsigned long)zti,
                (unsigned long)vptr);
        return vptr;
    }
    logWarn("RTTI: no %s candidate passed vtable-slot validation", className);
    return 0;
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

    // ---- build-family guard (AOB, exactly-once each) -----------------------
    // The LevelData::mTime accessor family proves this binary matches the
    // analyzed 1.26.6x family (time field at LevelData+0x2f0). If a future
    // build moved the field, these fail and the mod stays inert instead of
    // writing through a wrong offset.
    const SignatureDefinition &incDef =
        kSignatureDefinitions[static_cast<std::size_t>(SignatureId::LevelDataIncrementTime)];
    const SignatureDefinition &refDef =
        kSignatureDefinitions[static_cast<std::size_t>(SignatureId::LevelDataGetTimeRef)];
    void *inc = resolveViaAob(kLib, incDef.pattern, incDef.name.data());
    void *ref = resolveViaAob(kLib, refDef.pattern, refDef.name.data());
    if (inc == nullptr || ref == nullptr) {
        logError("LevelData time-accessor family not found "
                 "(increment=%p timeRef=%p) — unsupported build", inc, ref);
        return false;
    }

    // ---- RTTI vtable-slot binding ------------------------------------------
    const SignatureDefinition &tickDef =
        kSignatureDefinitions[static_cast<std::size_t>(SignatureId::LevelTick)];
    const SignatureDefinition &curDef =
        kSignatureDefinitions[static_cast<std::size_t>(SignatureId::LevelGetCurrentTick)];

    // dlsym first (honored by the task; both are stripped in current builds).
    void *tickDirect =
        resolveViaDlsym(tickDef.mangled.data(), kLib, api.base);
    api.levelVptr = reinterpret_cast<void *>(
        findClassVptr(kLib, tickDef.rtiName.data(), tickDef.vtableSlot));
    if (api.levelVptr != nullptr) {
        const auto vptrAddr = reinterpret_cast<std::uintptr_t>(api.levelVptr);
        const void *slotTick =
            *reinterpret_cast<const void *const *>(vptrAddr +
                                                   8 * tickDef.vtableSlot);
        const void *slotCur =
            *reinterpret_cast<const void *const *>(vptrAddr +
                                                   8 * curDef.vtableSlot);
        if (addrInExecRanges(kLib,
                             reinterpret_cast<std::uintptr_t>(slotTick)) &&
            addrInExecRanges(kLib,
                             reinterpret_cast<std::uintptr_t>(slotCur))) {
            api.hookTarget = const_cast<void *>(slotTick);
            api.getTimeRef = const_cast<void *>(slotCur);
            logInfo("vtable binding: Level::tick [slot %zu] at 0x%lx, "
                    "getCurrentTick [slot %zu] at 0x%lx",
                    static_cast<std::size_t>(tickDef.vtableSlot),
                    (unsigned long)slotTick,
                    static_cast<std::size_t>(curDef.vtableSlot),
                    (unsigned long)slotCur);
        }
    }
    if (tickDirect != nullptr && api.hookTarget == nullptr) {
        // dlsym fallback for the tick only when the walk failed; time access
        // has no exported symbol, so the mod stays inert without the walk.
        api.hookTarget = tickDirect;
        logInfo("Level::tick via dlsym at 0x%lx (vtable walk failed)",
                (unsigned long)tickDirect);
    }
    if (api.hookTarget == nullptr || api.getTimeRef == nullptr) {
        logError("Level vtable binding incomplete (hook=%p getTimeRef=%p) "
                 "— refusing to bind", api.hookTarget, api.getTimeRef);
        return false;
    }

    // ---- RTTI anchor for the authoritative-context guard --------------------
    const SignatureDefinition &rtiDef =
        kSignatureDefinitions[static_cast<std::size_t>(SignatureId::ServerLevelRtti)];
    api.serverLevelVptr = reinterpret_cast<void *>(findClassVptr(
        kLib, rtiDef.rtiName.data(), 2));
    if (api.serverLevelVptr == nullptr) {
        logError("no ServerLevel RTTI anchor — refusing to bind (cannot "
                 "distinguish authoritative side)");
        return false;
    }

    logInfo("TimeApi ready: hook=Level::tick[slot %zu] at 0x%lx "
            "getTimeRef=0x%lx serverLevelVptr=0x%lx",
            static_cast<std::size_t>(tickDef.vtableSlot),
            (unsigned long)api.hookTarget, (unsigned long)api.getTimeRef,
            (unsigned long)api.serverLevelVptr);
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
