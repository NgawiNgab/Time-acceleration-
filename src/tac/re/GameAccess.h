#pragma once

// Game access layer for the Time Accelerator.
//
// Resolves — at runtime, on whatever 1.26.6x build is loaded — the three
// anchors the mod needs:
//   1. the world tick function (Level::tick or ServerLevel::tick) to hook,
//   2. the time getter used by the tick path,
//   3. the time setter (Level::setTime / LevelData::setTime),
// plus the RTTI anchor used to verify that a Level* really is the
// authoritative local/server level (ServerLevel) before touching time.
//
// Resolution strategy (task requirement):
//   1. dlsym(RTLD_DEFAULT) on the mangled Itanium ABI names (works when the
//      build exports them),
//   2. AOB signature scan (research/signatures.json patterns, wildcards
//      masking every PC-relative immediate).
// A signature MUST match exactly once; otherwise the target stays unresolved
// and the mod refuses to install hooks (fail-safe, never guesses).

#include <cstdint>

#include "tac/re/Resolver.h"

namespace tac::re {

/** int64_t getTime(void* level) / void setTime(void* level, int64_t) — the
 *  exact widths are RE-confirmed against the anchor builds (LevelData stores
 *  a 32-bit time; the wrappers sign-extend). */
using GetTimeFn = std::int64_t (*)(void *level);
using SetTimeFn = void (*)(void *level, std::int64_t time);

struct TimeApi {
    std::uintptr_t base{};
    void *hookTarget{};     ///< Level::tick or ServerLevel::tick (absolute)
    void *getTime{};        ///< absolute, never null when ready()
    void *setTime{};        ///< absolute, never null when ready()
    void *serverLevelVptr{}; ///< expected vptr value of ServerLevel instances
    bool hookIsServerLevel{}; ///< true when hookTarget == ServerLevel::tick

    [[nodiscard]] bool ready() const noexcept {
        return base != 0 && hookTarget != nullptr && getTime != nullptr &&
               setTime != nullptr;
    }
};

/** Resolves the full API. Returns false when a mandatory anchor is missing
 *  (the caller must NOT install hooks). */
bool resolveGameApi(TimeApi &api);

/**
 * @brief Authoritative-context guard. True when `level` is a ServerLevel
 *        (local singleplayer/host world — the authoritative time source).
 *        False on null, on client-side levels (remote multiplayer sessions)
 *        and when the RTTI anchor is unavailable (then: fail-safe false for
 *        non-hooked-server paths, see hookIsServerLevel).
 */
bool isAuthoritativeServerLevel(const TimeApi &api, const void *level);

/** Diagnostic name of the hook target ("ServerLevel::tick"/"Level::tick"). */
const char *hookTargetName(const TimeApi &api);

} // namespace tac::re
