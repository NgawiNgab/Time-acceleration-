// Host unit tests (ASan/UBSan in CI): engine math, thread-safe day-skip
// queue, config round-trips, and AOB pattern parsing. No Android bindings.

#include <cassert>
#include <cstdio>
#include <string>

#include "timeaccel/AcceleratorCore.hpp"
#include "timeaccel/AcceleratorConfig.hpp"
#include "timeaccel/re/Signatures.hpp"
#include "tac/re/SignatureTable.inc"

using tac::AcceleratorCore;

static int gFailures = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            ++gFailures;                                                     \
        }                                                                    \
    } while (0)

static void test_speed_clamping() {
    AcceleratorCore core;
    core.setSpeed(0);
    CHECK(core.speed() == tac::kMinSpeed);
    core.setSpeed(500);
    CHECK(core.speed() == tac::kMaxSpeed);
    core.setSpeed(42);
    CHECK(core.speed() == 42);
    core.setSpeed(-7);
    CHECK(core.speed() == tac::kMinSpeed);
}

static void test_tick_plan_disabled() {
    AcceleratorCore core;
    core.setSpeed(50);
    const auto plan = core.consumeTickPlan();
    // Disabled: no multiplier extras, queue empty.
    CHECK(plan.extraTicks == 0);
    CHECK(plan.consumedSkipTicks == 0);
}

static void test_tick_plan_multiplier() {
    AcceleratorCore core;
    core.setEnabled(true);
    core.setSpeed(1);
    CHECK(core.consumeTickPlan().extraTicks == 0); // 1x = no extras
    core.setSpeed(100);
    CHECK(core.consumeTickPlan().extraTicks == 99);
    core.setSpeed(7);
    CHECK(core.consumeTickPlan().extraTicks == 6);
    // Disabled again -> extras stop.
    core.setEnabled(false);
    CHECK(core.consumeTickPlan().extraTicks == 0);
}

static void test_day_skip_queue() {
    AcceleratorCore core;
    core.requestDaySkip();
    CHECK(core.pendingSkipTicks() == tac::kTicksPerDay);
    core.requestDaySkip(2);
    CHECK(core.pendingSkipTicks() == 3 * tac::kTicksPerDay);

    // Skip application works even while the multiplier is disabled.
    core.setEnabled(false);
    const auto plan = core.consumeTickPlan();
    CHECK(plan.extraTicks == 3 * tac::kTicksPerDay);
    CHECK(plan.consumedSkipTicks == 3 * tac::kTicksPerDay);
    CHECK(core.pendingSkipTicks() == 0);

    // Combined: multiplier extras + skip in one tick.
    core.setEnabled(true);
    core.setSpeed(10);
    core.requestDaySkip(1);
    const auto plan2 = core.consumeTickPlan();
    CHECK(plan2.extraTicks == 9 + tac::kTicksPerDay);
    CHECK(core.pendingSkipTicks() == 0);

    // Invalid requests are ignored.
    core.requestDaySkip(0);
    core.requestDaySkip(-3);
    CHECK(core.pendingSkipTicks() == 0);
}

static void test_day_skip_cap() {
    AcceleratorCore core;
    for (int i = 0; i < 4096; ++i) core.requestDaySkip(1);
    CHECK(core.pendingSkipTicks() <= tac::kMaxPendingSkipTicks);
    const auto plan = core.consumeTickPlan();
    CHECK(plan.extraTicks == core.pendingSkipTicks() + plan.consumedSkipTicks);
    CHECK(core.pendingSkipTicks() == 0);
}

static void test_reset() {
    AcceleratorCore core;
    core.setEnabled(true);
    core.setSpeed(88);
    core.requestDaySkip(5);
    core.reset();
    CHECK(!core.enabled());
    CHECK(core.speed() == tac::kMinSpeed);
    CHECK(core.pendingSkipTicks() == 0);
}

static void test_config_roundtrip() {
    tac::AcceleratorSettings s;
    s.enabled = true;
    s.speed = 66;
    s.shortcutButton = false;
    s.toggleKeybind = "34";
    const std::string text = tac::serializeConfig(s);

    tac::AcceleratorSettings r;
    CHECK(tac::deserializeConfig(text, r));
    CHECK(r.enabled == true);
    CHECK(r.speed == 66);
    CHECK(r.shortcutButton == false);
    CHECK(r.toggleKeybind == "34");

    // Garbage keeps defaults.
    tac::AcceleratorSettings g;
    CHECK(!tac::deserializeConfig("{not json", g));
    CHECK(g.speed == 1);
}

static void test_config_keys() {
    tac::AcceleratorSettings s;
    CHECK(tac::applyConfigKey(s, "speed", "123"));
    CHECK(s.speed == tac::kMaxSpeed);
    CHECK(tac::applyConfigKey(s, "speed", "-5"));
    CHECK(s.speed == tac::kMinSpeed);
    CHECK(tac::applyConfigKey(s, "shortcutButton", "false"));
    CHECK(!s.shortcutButton);
    CHECK(tac::applyConfigKey(s, "toggleKeybind", "62"));
    CHECK(s.toggleKeybind == "62");
    // Unrecognized key + one-shot button key are not settings.
    CHECK(!tac::applyConfigKey(s, "unknownKey", "1"));
    CHECK(!tac::applyConfigKey(s, "addDayButton", "1"));
}

static void test_pattern_parsing() {
    std::uint8_t bytes[64], mask[64];
    std::size_t len = 0;

    CHECK(tac::re::parsePattern("AA BB ? CC", bytes, mask, 64, len));
    CHECK(len == 4);
    CHECK(bytes[0] == 0xAA && bytes[1] == 0xBB && bytes[2] == 0 &&
          bytes[3] == 0xCC);
    CHECK(mask[0] == 0xFF && mask[1] == 0xFF && mask[2] == 0 &&
          mask[3] == 0xFF);

    CHECK(tac::re::parsePattern("? ? ? 5F D0 3B D5", bytes, mask, 64, len));
    CHECK(len == 7);
    CHECK(bytes[3] == 0x5F && mask[3] == 0xFF);
    CHECK(mask[0] == 0 && mask[1] == 0 && mask[2] == 0);

    // Lowercase hex accepted.
    CHECK(tac::re::parsePattern("de ad be ef", bytes, mask, 64, len));
    CHECK(len == 4 && bytes[0] == 0xDE && bytes[3] == 0xEF);

    // Invalid inputs.
    CHECK(!tac::re::parsePattern("", bytes, mask, 64, len));
    CHECK(!tac::re::parsePattern("AA B", bytes, mask, 64, len));
    CHECK(!tac::re::parsePattern("ZZ", bytes, mask, 64, len));
    CHECK(!tac::re::parsePattern("AA BB CC DD EE FF GG", bytes, mask, 64, len));
    // Max length respected.
    CHECK(!tac::re::parsePattern("AA BB", bytes, mask, 1, len));
}

static void test_signature_table() {
    // The committed table must be complete and well-formed.
    CHECK(tac::re::SignatureCount ==
          static_cast<std::size_t>(tac::re::SignatureId::Count));
    for (std::size_t i = 0; i < tac::re::SignatureCount; ++i) {
        const auto &def = tac::re::kSignatureDefinitions[i];
        std::uint8_t bytes[512], mask[512];
        std::size_t len = 0;
        CHECK(def.name.size() > 0);
        // PENDING entries carry an empty pattern (fail-safe: nothing binds);
        // non-empty patterns must parse cleanly.
        if (def.pattern.empty()) continue;
        CHECK(tac::re::parsePattern(def.pattern, bytes, mask, 512, len));
    }
}

int main() {
    test_speed_clamping();
    test_tick_plan_disabled();
    test_tick_plan_multiplier();
    test_day_skip_queue();
    test_day_skip_cap();
    test_reset();
    test_config_roundtrip();
    test_config_keys();
    test_pattern_parsing();
    test_signature_table();

    if (gFailures == 0) {
        std::printf("ALL TESTS PASSED\n");
        return 0;
    }
    std::printf("%d FAILURE(S)\n", gFailures);
    return 1;
}
