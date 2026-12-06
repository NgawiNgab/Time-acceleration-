#pragma once

/**
 * @file TimeAccelerationMod.h
 * @brief Mod lifecycle object (PL_REGISTER_MOD target).
 *
 * Owns the Single Source of Truth accelerator state and the 2-entry ModMenu:
 *   1. "Time Accelerator"   — master toggle + Speed Multiplier slider (1x-100x)
 *                             + "+1 Day (+24,000 Ticks)" action button.
 *   2. "Shortcut Button"    — floating shortcut button visibility toggle +
 *                             always-on toggle keybind.
 * Toggling via the menu, the floating button or the keybind all funnel into
 * one state object (AcceleratorCore) and sync the menu UI back, so they can
 * never desync.
 */

#include <filesystem>
#include <string>

#include "timeaccel/AcceleratorConfig.hpp"
#include "timeaccel/AcceleratorCore.hpp"
#include "timeaccel/Version.hpp"
#include "pl/Mod.hpp"

namespace tac {

class TimeAccelerationMod {
public:
    static TimeAccelerationMod &instance();

    bool load(ll::mod::ModContext &context);
    bool enable(ll::mod::ModContext &context);
    bool disable(ll::mod::ModContext &context);
    bool unload(ll::mod::ModContext &context);

    [[nodiscard]] ll::mod::NativeMod &self() { return mSelf; }
    [[nodiscard]] AcceleratorCore &core() { return mCore; }

    /** SSOT write path used by every surface (menu/button/keybind). */
    void setEnabled(bool on, const char *source);
    void setSpeed(int speed);
    void requestDaySkip(); // +24,000 ticks (queued; UI thread safe)
    void setShortcutButtonVisible(bool visible);

private:
    TimeAccelerationMod()
        : mSelf(*ll::mod::NativeMod::current()) {}

    std::filesystem::path configFilePath();
    bool loadConfigFile();
    bool saveConfigFile();

    void pushSettingsToEngine();
    void registerMenu();
    void unregisterMenu();

    ll::mod::NativeMod &mSelf;
    AcceleratorCore mCore;
    AcceleratorSettings mSettings;

    bool mHooksInstalled{false};
    bool mMenuRegistered{false};
    bool mButtonRegistered{false};
    bool mSyncingMenu{false}; ///< reentrancy guard for setModuleEnabled echo
    int mDaySkipsQueued{0};   ///< diagnostics counter
};

} // namespace tac
