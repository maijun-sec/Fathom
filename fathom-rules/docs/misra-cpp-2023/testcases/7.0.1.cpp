// MISRA C++:2023 — Rule 7.0.1
// Category: Required
//
// There shall be no conversion from type bool.

#include <cstdint>

void takes_int(int32_t x);

void f(bool b) {
    int32_t x = b;          // Non-compliant — conversion from bool
    takes_int(b);           // Non-compliant
    (void)x;
}

// Compliant: explicit comparison
void g(bool b) {
    int32_t x = b ? 1 : 0;  // Compliant
    (void)x;
}
