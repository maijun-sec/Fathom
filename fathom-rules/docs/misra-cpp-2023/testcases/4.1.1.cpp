// MISRA C++:2023 — Rule 4.1.1
// Category: Required
// Analysis: Undecidable, System
//
// A program shall conform to ISO/IEC 14882:2017 (C++17).

#include <cstdint>

// Non-compliant: GCC builtin (compiler extension)
int32_t leading_zeros(uint32_t x) {
    return __builtin_clz(x);  // Non-compliant
}

// Non-compliant: __attribute__ on function
__attribute__((noreturn)) void die() {  // Non-compliant — use [[noreturn]]
    while (true) {}
}

// Non-compliant: __declspec on variable
__declspec(dllimport) int32_t external_var;  // Non-compliant

// Compliant: standard C++17 attribute
[[noreturn]] void die_clean() {
    while (true) {}
}

// Compliant: standard integer types
int32_t count_bits(uint32_t x) {
    int32_t n = 0;
    while (x) { x >>= 1; ++n; }
    return n;
}
