// MISRA C++:2023 — Rule 8.20.1
// Category: Advisory
//
// Unsigned arithmetic with constant operands should not wrap.

#include <cstdint>
#include <climits>

// Non-compliant: wraps at UINT32_MAX
uint32_t bad(uint32_t x) {
    return x + 1U;           // Non-compliant if x == UINT32_MAX
}

// Compliant: explicit check
uint32_t good(uint32_t x) {
    if (x == UINT32_MAX) return 0;
    return x + 1U;           // Compliant
}
