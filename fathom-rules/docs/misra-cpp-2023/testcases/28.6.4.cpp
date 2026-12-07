// MISRA C++:2023 — Rule 28.6.4
// Category: Required
//
// Result of remove/remove_if/unique/empty shall be used.

#include <algorithm>
#include <vector>
#include <cstdint>

// Non-compliant: ignore result of std::unique
void bad(std::vector<int32_t>& v) {
    std::unique(v.begin(), v.end());  // Non-compliant
}

// Compliant: erase-remove idiom
void good(std::vector<int32_t>& v) {
    v.erase(std::unique(v.begin(), v.end()), v.end());
}
