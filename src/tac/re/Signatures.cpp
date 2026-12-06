#include "timeaccel/re/Signatures.hpp"

#include <cctype>
#include <cstring>

// Generated AOB/dlsym table (see research/signatures.json + gen_header.py).
#include "tac/re/SignatureTable.inc"

namespace tac::re {

bool parsePattern(std::string_view pattern, std::uint8_t *outBytes,
                  std::uint8_t *outMask, std::size_t maxLen,
                  std::size_t &outLen) {
    outLen = 0;
    std::size_t i = 0;
    while (i < pattern.size()) {
        const char c = pattern[i];
        if (c == ' ' || c == '\t' || c == '\n') {
            ++i;
            continue;
        }
        if (outLen >= maxLen) return false;
        if (c == '?' || c == '*') {
            // Wildcard: skip the following '?' duplication gracefully.
            outBytes[outLen] = 0x00;
            outMask[outLen] = 0x00;
            ++outLen;
            ++i;
            // consume an optional second '?' of a "??" pair
            if (i < pattern.size() && pattern[i] == '?') ++i;
            continue;
        }
        if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
        if (i + 1 >= pattern.size() ||
            !std::isxdigit(static_cast<unsigned char>(pattern[i + 1]))) {
            return false;
        }
        const auto hexVal = [](char h) -> int {
            if (h >= '0' && h <= '9') return h - '0';
            if (h >= 'a' && h <= 'f') return h - 'a' + 10;
            return h - 'A' + 10;
        };
        outBytes[outLen] = static_cast<std::uint8_t>((hexVal(c) << 4) |
                                                     hexVal(pattern[i + 1]));
        outMask[outLen] = 0xFF;
        ++outLen;
        i += 2;
    }
    return outLen > 0;
}

} // namespace tac::re
