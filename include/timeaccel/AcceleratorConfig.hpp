#pragma once

/**
 * @file AcceleratorConfig.hpp
 * @brief JSON config persistence for the Time Accelerator.
 *
 * Stored as config/config.json inside the mod's LeviLauncher data dir. The
 * same keys are registered in the ModMenu so menu state, floating shortcut
 * button state and the persisted file stay in sync (Single Source of Truth).
 */

#include <string>

#include "timeaccel/AcceleratorCore.hpp"

namespace tac {

constexpr const char *kConfigFileName = "config.json";

/** ModMenu module ids (Single Source of Truth — 2-entry pattern). */
constexpr const char *kMainModuleId = "timeaccel.main";
constexpr const char *kShortcutModuleId = "timeaccel.shortcut";
constexpr const char *kShortcutButtonId = "timeaccel.shortcut.button";

/** Config keys shared between the ModMenu, the floating button and JSON. */
namespace keys {
inline constexpr const char *kSpeed = "speed";
inline constexpr const char *kAddDay = "addDayButton";
inline constexpr const char *kShortcutButton = "shortcutButton";
inline constexpr const char *kToggleKeybind = "toggleKeybind";
} // namespace keys

struct AcceleratorSettings {
    bool enabled{false};     ///< master toggle (mirrors ModMenu module state)
    int speed{1};            ///< 1x..100x multiplier
    bool shortcutButton{true}; ///< floating shortcut button visible
    std::string toggleKeybind{}; ///< always-on keybind (launcher-encoded)
};

/** Applies a single key/value pair (string values from modmenu callbacks).
 *  Returns true when the key was recognized. `addDayButton` is NOT applied
 *  here — it is a one-shot action handled by the mod object. */
bool applyConfigKey(AcceleratorSettings &s, const std::string &key,
                    const std::string &value);

/** Serializes the full settings to JSON text. */
std::string serializeConfig(const AcceleratorSettings &s);

/** Parses JSON text into settings (missing keys keep their current value). */
bool deserializeConfig(const std::string &text, AcceleratorSettings &s);

} // namespace tac
