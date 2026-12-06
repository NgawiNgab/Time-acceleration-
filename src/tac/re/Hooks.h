#pragma once

// Hook installation + the Level::tick / ServerLevel::tick detour.
//
// The detour is the ONLY place that talks to the game: it consumes the tick
// plan (multiplier + queued day skips) on the game thread and applies it via
// the resolved time setter — Level::setTime is never invoked from a UI thread
// (task thread-safety requirement).
//
// Guards, in order:
//   1. null Level*,
//   2. hooks not ready / resolver failed,
//   3. non-authoritative context (client-side level in remote multiplayer),
//   4. zero-plan fast path (disabled, speed 1, empty queue).

#include "tac/re/GameAccess.h"

namespace tac {

class AcceleratorCore;

namespace re {

class HookManager {
public:
    static HookManager &instance();

    /** Resolves nothing by itself — the caller passes a ready TimeApi. */
    bool install(const TimeApi &api, AcceleratorCore &core);
    void uninstall();

    bool installed() const { return mInstalled; }
    const TimeApi &api() const { return mApi; }
    AcceleratorCore *core() const { return mCore; }

    /** Tick-thread entry: guards + tick-plan consumption + time apply. */
    void onTick(void *level);

    void *origTick() const { return mOrigTick; }

    static std::int64_t clampTickDelta(std::int64_t delta);

private:
    HookManager() = default;

    TimeApi mApi{};
    AcceleratorCore *mCore{nullptr};
    void *mOrigTick{nullptr};
    bool mInstalled{false};
};

} // namespace re
} // namespace tac
