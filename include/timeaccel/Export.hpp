#pragma once

/**
 * @file Export.hpp
 * @brief Symbol visibility helpers for the Time Accelerator mod.
 */

#if defined(__GNUC__) || defined(__clang__)
#define TAC_API __attribute__((visibility("default")))
#else
#define TAC_API
#endif
