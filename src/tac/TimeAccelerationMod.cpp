#include "tac/TimeAccelerationMod.h"

#include <cstdio>
#include <cstdlib>
#include <dlfcn.h>
#include <filesystem>
#include <fstream>
#include <utility>

#include "timeaccel/AcceleratorConfig.hpp"
#include "timeaccel/Version.hpp"
#include "tac/re/Hooks.h"
#include "tac/re/Logger.h"
#include "pl/ModMenu.hpp"

namespace tac {

namespace {

// Floating shortcut button icon — a clean, centered clock / fast-forward
// glyph: circular clock face with a centered double fast-forward chevron.
// '%' is URL-escaped ("%23") for '#' as in the launcher SVG pipeline.
constexpr const char *kShortcutSvgNormal =
    "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' width='24' "
    "height='24'>"
    "<circle cx='12' cy='12' r='9.6' fill='none' stroke='%23FFFFFF' "
    "stroke-width='1.7'/>"
    "<path d='M7.1 8.1v7.8l4.55-3.9z' fill='%23FFFFFF'/>"
    "<path d='M12.35 8.1v7.8l4.55-3.9z' fill='%23FFFFFF'/>"
    "</svg>";

// Active state: accent-filled face, dark chevrons — reads instantly.
constexpr const char *kShortcutSvgActive =
    "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' width='24' "
    "height='24'>"
    "<circle cx='12' cy='12' r='10.4' fill='%234AE0A0'/>"
    "<path d='M7.1 8.1v7.8l4.55-3.9z' fill='%23111111'/>"
    "<path d='M12.35 8.1v7.8l4.55-3.9z' fill='%23111111'/>"
    "</svg>";

// unregisterModule/unregisterButton take std::string_view, whose mangled name
// depends on the libc++ ABI flavor (__ndk1 vs __1) libpreloader.so was built
// with; resolve dynamically trying both spellings (LeviLauncher convention).
template <typename Fn>
Fn resolveAnyOf(const std::initializer_list<const char *> &names) {
    for (const char *n : names) {
        if (void *p = dlsym(RTLD_DEFAULT, n)) return reinterpret_cast<Fn>(p);
    }
    return nullptr;
}

void unregisterModmenuModule(std::string_view moduleId) {
    using Fn = void (*)(std::string_view);
    const auto fn = resolveAnyOf<Fn>({
        "_ZN2pl7modmenu16unregisterModuleESt17basic_string_viewIcSt11char_"
        "traitsIcEE",
        "_ZN2pl7modmenu16unregisterModuleENSt3__117basic_string_viewIcNS1_"
        "11char_traitsIcEEEE",
        "_ZN2pl7modmenu16unregisterModuleENSt6__ndk117basic_string_viewIcNS1_"
        "11char_traitsIcEEEE",
    });
    if (fn != nullptr) {
        fn(moduleId);
    } else {
        re::logWarn("pl::modmenu::unregisterModule unavailable; module stays "
                    "registered");
    }
}

void unregisterModmenuButton(std::string_view buttonId) {
    using Fn = void (*)(std::string_view);
    const auto fn = resolveAnyOf<Fn>({
        "_ZN2pl7modmenu16unregisterButtonESt17basic_string_viewIcSt11char_"
        "traitsIcEE",
        "_ZN2pl7modmenu16unregisterButtonENSt3__117basic_string_viewIcNS1_"
        "11char_traitsIcEEEE",
        "_ZN2pl7modmenu16unregisterButtonENSt6__ndk117basic_string_viewIcNS1_"
        "11char_traitsIcEEEE",
    });
    if (fn != nullptr) {
        fn(buttonId);
    } else {
        re::logWarn("pl::modmenu::unregisterButton unavailable; button stays "
                    "registered");
    }
}

// setModuleEnabled(std::string_view, bool) — dlsym'd for the same ABI-flavor
// reason as the unregister pair (keeps every link-time pl:: import free of
// std-type mangles so dlopen cannot fail on a toolchain variance).
void syncModmenuModuleEnabled(std::string_view moduleId, bool enabled) {
    using Fn = void (*)(std::string_view, bool);
    static const auto fn = resolveAnyOf<Fn>({
        "_ZN2pl7modmenu16setModuleEnabledESt17basic_string_viewIcSt11char_"
        "traitsIcEEb",
        "_ZN2pl7modmenu16setModuleEnabledENSt3__117basic_string_viewIcNS1_"
        "11char_traitsIcEEEEb",
        "_ZN2pl7modmenu16setModuleEnabledENSt6__ndk117basic_string_viewIcNS1_"
        "11char_traitsIcEEEEb",
    });
    if (fn != nullptr) {
        fn(moduleId, enabled);
    } else {
        re::logWarn("pl::modmenu::setModuleEnabled unavailable; menu stays "
                    "in its own state");
    }
}

} // namespace

TimeAccelerationMod &TimeAccelerationMod::instance() {
    static TimeAccelerationMod inst;
    return inst;
}

std::filesystem::path TimeAccelerationMod::configFilePath() {
    return self().getConfigDir() / kConfigFileName;
}

bool TimeAccelerationMod::loadConfigFile() {
    std::error_code ec;
    std::filesystem::create_directories(self().getConfigDir(), ec);
    const auto path = configFilePath();
    std::ifstream in(path, std::ios::binary);
    if (!in.good()) {
        // First run: write the defaults.
        saveConfigFile();
        return true;
    }
    std::string text((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
    if (!deserializeConfig(text, mSettings)) {
        re::logWarn("config.json parse failed; keeping defaults");
        return false;
    }
    return true;
}

bool TimeAccelerationMod::saveConfigFile() {
    std::error_code ec;
    std::filesystem::create_directories(self().getConfigDir(), ec);
    std::ofstream out(configFilePath(), std::ios::binary | std::ios::trunc);
    if (!out.good()) return false;
    out << serializeConfig(mSettings);
    return true;
}

void TimeAccelerationMod::pushSettingsToEngine() {
    mCore.setEnabled(mSettings.enabled);
    mCore.setSpeed(mSettings.speed);
}

void TimeAccelerationMod::setEnabled(bool on, const char *source) {
    mSettings.enabled = on;
    pushSettingsToEngine();
    saveConfigFile();

    // Sync the ModMenu UI (SSOT) — guard against launcher echo callbacks.
    if (mMenuRegistered && !mSyncingMenu) {
        mSyncingMenu = true;
        syncModmenuModuleEnabled(kMainModuleId, on);
        mSyncingMenu = false;
    }

    re::logInfo("accelerator %s (via %s)", on ? "enabled" : "disabled", source);
}

void TimeAccelerationMod::setSpeed(int speed) {
    mSettings.speed = speed;
    pushSettingsToEngine();
    saveConfigFile();
}

void TimeAccelerationMod::requestDaySkip() {
    // UI thread: queue only. The hooked game thread applies it via
    // Level::setTime inside the next tick (thread-safety requirement).
    mCore.requestDaySkip(1);
    const int queued = ++mDaySkipsQueued;
    re::logInfo("+1 day queued (24000 ticks) [queue op #%d]", queued);
}

void TimeAccelerationMod::setShortcutButtonVisible(bool visible) {
    mSettings.shortcutButton = visible;
    saveConfigFile();

    if (!mMenuRegistered) return;
    if (visible && !mButtonRegistered) {
        registerMenu(); // registerMenu re-registers only the missing button
    } else if (!visible && mButtonRegistered) {
        unregisterModmenuButton(kShortcutButtonId);
        mButtonRegistered = false;
    }
}

void TimeAccelerationMod::registerMenu() {
    using namespace pl::modmenu;

    // ---- Entry 1: Time Accelerator (main) ---------------------------------
    if (!mMenuRegistered) {
        ModuleBuilder main(kMainModuleId, "Time Accelerator");
        main.description("Speeds up the world clock of local/singleplayer/"
                         "host worlds: day-night cycle, weather, crops and "
                         "the Days Played counter advance at 1x-100x.")
            .modId(kModId)
            .defaultEnabled(mSettings.enabled)
            .onToggle([this](std::string_view, bool enabled) {
                if (mSyncingMenu) return; // ignore SSOT echo
                setEnabled(enabled, "ModMenu");
            })
            .onConfigChanged(
                [this](std::string_view, std::string_view key,
                       std::string_view value) {
                    if (key == keys::kSpeed) {
                        setSpeed(std::atoi(std::string(value).c_str()));
                    } else if (key == keys::kAddDay) {
                        // One-shot action: instant +1 day (+24,000 ticks).
                        requestDaySkip();
                    }
                })
            .config(keys::kSpeed, "Speed Multiplier", ConfigType::SliderInt,
                    std::to_string(mSettings.speed), std::to_string(kMinSpeed),
                    std::to_string(kMaxSpeed))
            .config(keys::kAddDay, "+1 Day (+24,000 Ticks)", ConfigType::Button,
                    "0");

        mMenuRegistered = main.registerModule();
        if (!mMenuRegistered) {
            re::logError("failed to register the Time Accelerator module");
        }
    }

    // ---- Entry 2: Shortcut Button + always-on keybind ---------------------
    {
        ModuleBuilder shortcut(kShortcutModuleId, "Shortcut Button");
        shortcut.description("Floating shortcut button visibility and the "
                             "always-on accelerator toggle keybind.")
            .modId(kModId)
            .defaultEnabled(true)
            .onConfigChanged(
                [this](std::string_view, std::string_view key,
                       std::string_view value) {
                    if (key == keys::kShortcutButton) {
                        setShortcutButtonVisible(value == "1" ||
                                                 value == "true");
                    } else if (key == keys::kToggleKeybind) {
                        mSettings.toggleKeybind = std::string(value);
                        saveConfigFile();
                    }
                })
            .onKeybind([this](std::string_view, std::string_view key,
                              bool isDown) {
                if (!isDown) return;
                if (key != keys::kToggleKeybind) return;
                // Always-on keybind: works regardless of module state.
                setEnabled(!mCore.enabled(), "Keybind");
            })
            .config(keys::kShortcutButton, "Shortcut Button",
                    ConfigType::Toggle,
                    mSettings.shortcutButton ? "true" : "false")
            .config(keys::kToggleKeybind, "Toggle Accelerator (Keybind)",
                    ConfigType::Keybind, mSettings.toggleKeybind);

        const bool shortcutOk = shortcut.registerModule();
        if (!shortcutOk) {
            re::logError("failed to register the Shortcut Button module");
        }

        // Floating SVG shortcut button (clock/fast-forward glyph).
        if (mSettings.shortcutButton && !mButtonRegistered) {
            ButtonBuilder btn(kShortcutButtonId, "Time Accelerator Shortcut");
            btn.moduleId(kShortcutModuleId)
                .modId(kModId)
                .label("Time")
                .behavior(ButtonBehavior::Toggle)
                .styleColors(0xCC24282CU, 0xFF4AE0A0U, 0x994AE0A0U)
                .textColor(0xFFFFFFFFU)
                .activeTextColor(0xFF000000U)
                .svgIcon(kShortcutSvgNormal)
                .activeSvgIcon(kShortcutSvgActive)
                .onEvent([this](std::string_view, ButtonEvent event,
                                float value) {
                    if (event == ButtonEvent::StateChanged) {
                        setEnabled(value > 0.5f, "ShortcutButton");
                    }
                });
            mButtonRegistered = btn.registerButton();
            if (!mButtonRegistered) {
                re::logError("failed to register the floating shortcut button");
            }
        }
    }
}

void TimeAccelerationMod::unregisterMenu() {
    if (mButtonRegistered) {
        unregisterModmenuButton(kShortcutButtonId);
        mButtonRegistered = false;
    }
    if (mMenuRegistered) {
        unregisterModmenuModule(kShortcutModuleId);
        unregisterModmenuModule(kMainModuleId);
        mMenuRegistered = false;
    }
}

bool TimeAccelerationMod::load(ll::mod::ModContext &) {
    auto &selfRef = self();
    selfRef.getLogger().info("Time Accelerator %s loading (1.26.6x "
                             "cross-version, dynamic resolution)",
                             kModVersion);

    std::error_code ec;
    std::filesystem::create_directories(selfRef.getConfigDir(), ec);
    std::filesystem::create_directories(selfRef.getDataDir(), ec);
    loadConfigFile();
    return true;
}

bool TimeAccelerationMod::enable(ll::mod::ModContext &) {
    pushSettingsToEngine();

    // Resolve + hook the game (fail-safe: on resolution failure the mod stays
    // loaded with its menu functional but inert — never guesses addresses).
    re::TimeApi api;
    if (re::resolveGameApi(api)) {
        mHooksInstalled = re::HookManager::instance().install(api, mCore);
        if (!mHooksInstalled) {
            self().getLogger().error(
                "hook installation failed — accelerator stays inert");
        }
    } else {
        self().getLogger().error(
            "game anchors not resolved for this build — accelerator stays "
            "inert (see research/ for supported builds)");
    }

    registerMenu();
    self().getLogger().info("Time Accelerator enabled");
    return true;
}

bool TimeAccelerationMod::disable(ll::mod::ModContext &) {
    unregisterMenu();
    if (mHooksInstalled) {
        re::HookManager::instance().uninstall();
        mHooksInstalled = false;
    }
    mCore.reset();
    saveConfigFile();
    self().getLogger().info("Time Accelerator disabled");
    return true;
}

bool TimeAccelerationMod::unload(ll::mod::ModContext &) {
    saveConfigFile();
    self().getLogger().info("Time Accelerator unloaded");
    return true;
}

} // namespace tac
