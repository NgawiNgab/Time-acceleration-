#pragma once

/**
 * @file AcceleratorCore.hpp
 * @brief Pure, host-testable engine of the Time Accelerator.
 *
 * Holds the accelerator state shared between Android UI threads (ModMenu
 * callbacks, floating shortcut button, keybinds) and the game tick thread
 * that consumes tick plans inside the hooked Level::tick.
 *
 * Thread contract (task requirement):
 *   - UI threads may only call setEnabled/setSpeed/requestDaySkip — every
 *     field is std::atomic, and Level::setTime is NEVER called from a UI
 *     thread.
 *   - The game thread (hooked Level::tick) is the sole consumer of
 *     consumeTickPlan(), and the only place that talks to the game.
 */

#include <atomic>
#include <cstdint>

namespace tac {

/// In-game ticks per Minecraft day (24,000 ticks = 1 day).
inline constexpr std::int64_t kTicksPerDay = 24000;

/// Speed slider bounds: 1x .. 100x.
inline constexpr int kMinSpeed = 1;
inline constexpr int kMaxSpeed = 100;

/// Upper bound for queued skip ticks (100 queued days) so a UI bug can never
/// push the world time absurdly far or overflow the accumulator.
inline constexpr std::int64_t kMaxPendingSkipTicks = kTicksPerDay * 1000;

/**
 * @brief Accelerator state machine.
 */
class AcceleratorCore {
public:
    // ---- UI-thread surface -------------------------------------------------

    void setEnabled(bool on) noexcept {
        mEnabled.store(on, std::memory_order_release);
    }

    [[nodiscard]] bool enabled() const noexcept {
        return mEnabled.load(std::memory_order_acquire);
    }

    /** Clamps into [kMinSpeed, kMaxSpeed] before storing. */
    void setSpeed(int speed) noexcept {
        if (speed < kMinSpeed) speed = kMinSpeed;
        if (speed > kMaxSpeed) speed = kMaxSpeed;
        mSpeed.store(speed, std::memory_order_release);
    }

    [[nodiscard]] int speed() const noexcept {
        return mSpeed.load(std::memory_order_acquire);
    }

    /**
     * @brief Queues an instant day skip (+24,000 ticks per day) from the UI
     *        thread. The skip is consumed later, on the game thread, inside
     *        the hooked tick — never applied concurrently.
     */
    void requestDaySkip(std::int64_t days = 1) noexcept {
        if (days <= 0) return;
        addPendingSkipTicks(days * kTicksPerDay);
    }

    void addPendingSkipTicks(std::int64_t ticks) noexcept {
        if (ticks <= 0) return;
        const std::int64_t current = mPendingSkipTicks.load(std::memory_order_relaxed);
        std::int64_t next = current + ticks;
        while (next > kMaxPendingSkipTicks) next -= ticks; // never exceed the cap
        // CAS loop saturates at the cap; simple and UI-spam safe.
        std::int64_t observed = current;
        while (!mPendingSkipTicks.compare_exchange_weak(
                observed,
                observed + ticks <= kMaxPendingSkipTicks ? observed + ticks
                                                         : kMaxPendingSkipTicks,
                std::memory_order_acq_rel, std::memory_order_relaxed)) {
            // observed updated by the failed CAS; retry.
        }
        (void)next;
    }

    [[nodiscard]] std::int64_t pendingSkipTicks() const noexcept {
        return mPendingSkipTicks.load(std::memory_order_acquire);
    }

    // ---- Game-thread surface (hooked Level::tick only) ---------------------

    /**
     * @brief Per-tick work item for the hook.
     */
    struct TickPlan {
        std::int64_t extraTicks{}; ///< add via Level::setTime(getTime() + extra)
        std::int64_t consumedSkipTicks{}; ///< drained from the queue (diagnostics)
    };

    /**
     * @brief Computes this tick's plan and drains the pending-skip queue.
     *
     * extraTicks = (enabled ? speed - 1 : 0) + queuedSkipTicks, so the
     * original tick keeps its own natural +1 and the world advances at
     * exactly `speed` times normal rate while queued skips are one-shot.
     */
    [[nodiscard]] TickPlan consumeTickPlan() noexcept {
        TickPlan plan;
        plan.consumedSkipTicks = mPendingSkipTicks.exchange(0, std::memory_order_acq_rel);
        if (enabled()) {
            const int s = speed();
            if (s > kMinSpeed) plan.extraTicks += static_cast<std::int64_t>(s) - 1;
        }
        plan.extraTicks += plan.consumedSkipTicks;
        return plan;
    }

    // ---- Diagnostics -------------------------------------------------------

    /** Restores a previously drained queue (unit tests / rollback paths). */
    void restorePendingSkipTicks(std::int64_t ticks) noexcept {
        mPendingSkipTicks.store(ticks, std::memory_order_release);
    }

    /** Resets everything to defaults (mod disable). */
    void reset() noexcept {
        setEnabled(false);
        setSpeed(kMinSpeed);
        mPendingSkipTicks.store(0, std::memory_order_release);
    }

private:
    std::atomic<bool> mEnabled{false};
    std::atomic<int> mSpeed{kMinSpeed};
    std::atomic<std::int64_t> mPendingSkipTicks{0};
};

} // namespace tac
