// MISRA C++:2023 — Rule 0.2.2
// Category: Required
// Analysis: Decidable, Single Translation Unit
//
// A named function parameter shall be used at least once.

#include <cstdint>

// Non-compliant: named parameter never used
int32_t bad(int32_t a, int32_t b) {
    return b + 1;           // Non-compliant — a unused
}

// Compliant: all parameters used
int32_t good(int32_t a, int32_t b) {
    return a + b;
}

// Compliant: unnamed parameter
int32_t unnamed(int32_t /*a*/, int32_t b) {
    return b;
}

// Non-compliant: static helper parameter unused
static int32_t helper(int32_t x, int32_t y) {
    return x * 2;           // Non-compliant — y unused
}
