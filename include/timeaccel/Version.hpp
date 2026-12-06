#pragma once

/**
 * @file Version.hpp
 * @brief Build identity constants for the Time Accelerator mod.
 */

namespace tac {

inline constexpr const char *kModName = "Time Accelerator";
inline constexpr const char *kModAuthor = "NgawiNgab";
inline constexpr const char *kModVersion = "1.0.0";
inline constexpr const char *kModId = "TimeAcceleration";

/**
 * @brief Minecraft Bedrock builds this mod supports at runtime.
 *
 * Resolution is fully dynamic (dlsym first, then AOB signature scanning), so
 * any 1.26.6x build matches as long as the signatures verify. The manifest
 * uses the launcher's wildcard form and does not lock out 1.26.60.x /
 * 1.26.62.x (verified against BedrockTools "1.26.6X.X" and the LeviLauncher
 * manifest reader, which treats the list as informational).
 */
inline constexpr const char *kTargetMinecraftVersions[] = {
    "1.26.60", "1.26.62", "1.26.66",
};

} // namespace tac
