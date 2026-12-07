// MISRA C++:2023 — Rule 7.0.6
// Category: Required
//
// Numeric assignment shall be appropriate.

#include <cstdint>

// Non-compliant: float to int
void bad1() {
    double d = 3.14;
    int32_t i = d;          // Non-compliant
    (void)i;
}

// Non-compliant: narrowing
void bad2() {
    int32_t big = 100000;
    int16_t small = big;    // Non-compliant
    (void)small;
}

// Compliant: explicit cast documents intent
void good1() {
    double d = 3.14;
    int32_t i = static_cast<int32_t>(d);  // Compliant
    (void)i;
}
