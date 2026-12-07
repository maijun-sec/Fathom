// MISRA C++:2023 — Rule 7.0.5
// Category: Required
//
// Promotion/conversion shall not change signedness.

#include <cstdint>

// Non-compliant: signed + unsigned
uint32_t bad1(int32_t a, uint32_t b) {
    return a + b;           // Non-compliant — signedness change
}

// Non-compliant: comparison signed vs unsigned
int32_t bad2(int32_t a, uint32_t b) {
    if (a < b) return 1;    // Non-compliant
    return 0;
}

// Compliant: cast to common type explicitly
uint32_t good1(int32_t a, uint32_t b) {
    return static_cast<uint32_t>(a) + b;  // Compliant
}
