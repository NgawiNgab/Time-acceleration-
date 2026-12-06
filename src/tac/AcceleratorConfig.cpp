#include "timeaccel/AcceleratorConfig.hpp"

#include <cstdlib>

#include <nlohmann/json.hpp>

namespace tac {

bool applyConfigKey(AcceleratorSettings &s, const std::string &key,
                    const std::string &value) {
    try {
        if (key == keys::kSpeed) {
            s.speed = std::atoi(value.c_str());
            if (s.speed < kMinSpeed) s.speed = kMinSpeed;
            if (s.speed > kMaxSpeed) s.speed = kMaxSpeed;
        } else if (key == keys::kShortcutButton) {
            s.shortcutButton = value == "1" || value == "true";
        } else if (key == keys::kToggleKeybind) {
            s.toggleKeybind = value;
        } else {
            return false;
        }
    } catch (...) {
        return false;
    }
    return true;
}

std::string serializeConfig(const AcceleratorSettings &s) {
    nlohmann::ordered_json j;
    j["enabled"] = s.enabled;
    j[keys::kSpeed] = s.speed;
    j[keys::kShortcutButton] = s.shortcutButton;
    j[keys::kToggleKeybind] = s.toggleKeybind;
    return j.dump(4);
}

bool deserializeConfig(const std::string &text, AcceleratorSettings &s) {
    try {
        const auto j = nlohmann::json::parse(text);
        if (j.contains("enabled") && j["enabled"].is_boolean())
            s.enabled = j["enabled"].get<bool>();
        if (j.contains(keys::kSpeed) && j[keys::kSpeed].is_number_integer())
            s.speed = j[keys::kSpeed].get<int>();
        if (j.contains(keys::kShortcutButton) &&
            j[keys::kShortcutButton].is_boolean())
            s.shortcutButton = j[keys::kShortcutButton].get<bool>();
        if (j.contains(keys::kToggleKeybind) &&
            j[keys::kToggleKeybind].is_string())
            s.toggleKeybind = j[keys::kToggleKeybind].get<std::string>();
    } catch (...) {
        return false;
    }
    // Normalize.
    if (s.speed < kMinSpeed) s.speed = kMinSpeed;
    if (s.speed > kMaxSpeed) s.speed = kMaxSpeed;
    return true;
}

} // namespace tac
