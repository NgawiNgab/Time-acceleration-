#pragma once

// Game access layer for the Time Accelerator.
//
// Resolves — at runtime, on whatever 1.26.6x build is loaded — the anchors
// proven by the 2026-12-06 static analysis (research/RE_NOTES.md):
//   1. the world tick function to hook: Level vtable slot 121 (Level::tick),
//   2. the world-time reference: Level vtable slot 81 (getCurrentTick) whose
//      `Tick const&` result points at the authoritative int64 time field the
//      engine advances once per tick (LevelData::mTime at LevelData+0x2f0),
//   3. the RTTI anchor used to verify that a Level* really is the
//      authoritative local/server level (ServerLevel) before touching time.
//
// Resolution strategy (task requirement — dynamic resolution, nothing
// hardcoded):
//   1. dlsym(RTLD_DEFAULT) on the mangled Itanium ABI names (when exported),
//   2. RTTI vtable walk (_ZTS -> _ZTI -> _ZTV, relocated runtime memory),
//   3. AOB signature scan (research/signatures.json patterns, wildcards
//      masking every PC-relative immediate).
// Every AOB anchor MUST match exactly once; the LevelData::mTime accessor
// family additionally acts as a build-family guard: a binary whose time field
// moved fails the check and the mod refuses to install hooks (fail-safe,
// never guesses).
//
// The engine already increments mTime once per tick; the hook adds the
// user's extra ticks through the same int64 field, so day/night, weather,
// crop schedules and the Days Played counter all progress naturally and
// level.dat stays consistent (it is saved from this very field).

#include <cstdint>

#include "tac/re/Resolver.h"

namespace tac::re {

/** Tick const& Level::getCurrentTick(void* level) -> int64_t* to mTime. */
using GetTimeRefFn = std::int64_t *(*)(void *level);

struct TimeApi {
    std::uintptr_t base{};       ///< libminecraftpe.so load base
    void *hookTarget{};          ///< Level::tick (absolute address)
    void *getTimeRef{};          ///< Tick const& getter (absolute, slot 81)
    void *levelVptr{};           ///< expected vptr of Level instances (diagnostic)
    void *serverLevelVptr{};     ///< expected vptr of ServerLevel instances
    bool hookIsServerLevel{};    ///< reserved (we always hook Level::tick)

    [[nodiscard]] bool ready() const noexcept {
        return base != 0 && hookTarget != nullptr && getTimeRef != nullptr;
    }
};

/** Resolves the full API. Returns false when a mandatory anchor is missing
 *  (the caller must NOT install hooks). */
bool resolveGameApi(TimeApi &api);

/**
 * @brief Authoritative-context guard. True when `level` is a ServerLevel
 *        (local singleplayer/host world — the authoritative time source).
 *        False on null, on client-side levels (remote multiplayer sessions)
 *        and when the RTTI anchor is unavailable.
 */
bool isAuthoritativeServerLevel(const TimeApi &api, const void *level);

/** Diagnostic name of the hook target ("Level::tick"; ServerLevel::tick is
 *  reserved for a future build where that symbol is directly resolvable). */
const char *hookTargetName(const TimeApi &api);

} // namespace tac::re
