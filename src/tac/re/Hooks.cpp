#include "tac/re/Hooks.h"

#include <cstdint>

#include "timeaccel/AcceleratorCore.hpp"
#include "tac/re/Logger.h"
#include "pl/memory/Hook.hpp"

namespace tac::re {

namespace {

// Level::tick(this) / ServerLevel::tick(this) — AArch64 AAPCS: this in x0.
void levelTickDetour(void *level) {
    HookManager &hm = HookManager::instance();
    if (level != nullptr && hm.installed()) {
        hm.onTick(level);
    }
    // Original runs last (trampoline tail), matching the LeviLauncher mod
    // convention (see Apollon KillAura port notes).
    reinterpret_cast<void (*)(void *)>(hm.origTick())(level);
}

constexpr std::int64_t kMaxTimeTicks = 2147483000; // stays inside int32 time

} // namespace

HookManager &HookManager::instance() {
    static HookManager inst;
    return inst;
}

std::int64_t HookManager::clampTickDelta(std::int64_t delta) {
    if (delta < 0) return 0;
    if (delta > kMaxTimeTicks) return kMaxTimeTicks;
    return delta;
}

bool HookManager::install(const TimeApi &api, AcceleratorCore &core) {
    if (mInstalled) return true;
    if (!api.ready()) {
        logError("TimeApi not ready; refusing to hook");
        return false;
    }
    mApi = api;
    mCore = &core;

    if (pl::memory::hook(reinterpret_cast<void *>(mApi.hookTarget),
                         reinterpret_cast<void *>(&levelTickDetour),
                         &mOrigTick) != 0) {
        logError("failed to hook %s", hookTargetName(mApi));
        return false;
    }
    mInstalled = true;
    logInfo("hooks installed (%s at 0x%lx)", hookTargetName(mApi),
            (unsigned long)mApi.hookTarget);
    return true;
}

void HookManager::uninstall() {
    if (!mInstalled) return;
    pl::memory::unhook(reinterpret_cast<void *>(mApi.hookTarget),
                       reinterpret_cast<void *>(&levelTickDetour));
    mOrigTick = nullptr;
    mInstalled = false;
    logInfo("hooks uninstalled");
}

// Defined out-of-line to keep the detour small.
void HookManager::onTick(void *level) {
    if (mCore == nullptr) return;
    const TimeApi &api = mApi;
    if (!isAuthoritativeServerLevel(api, level)) return;

    const AcceleratorCore::TickPlan plan = mCore->consumeTickPlan();
    if (plan.extraTicks <= 0) return;

    // Tick const& Level::getCurrentTick(level) -> int64_t* to the engine's
    // own per-tick world-time field (LevelData::mTime, int64 at +0x2f0 —
    // verified against both anchor builds; see research/signatures.json).
    const auto getTimeRef = reinterpret_cast<GetTimeRefFn>(api.getTimeRef);
    std::int64_t *pTime = getTimeRef(level);
    if (pTime == nullptr) return;

    const std::int64_t current = *pTime;
    const std::int64_t next = current + clampTickDelta(plan.extraTicks);
    if (next == current || next < 0) return;
    *pTime = next;

    if (plan.consumedSkipTicks > 0) {
        logInfo("day skip applied: %lld ticks (time %lld -> %lld)",
                (long long)plan.consumedSkipTicks, (long long)current,
                (long long)next);
    }
}

} // namespace tac::re
