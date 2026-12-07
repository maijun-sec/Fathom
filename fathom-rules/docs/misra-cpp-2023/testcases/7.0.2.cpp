// MISRA C++:2023 — Rule 7.0.2
// Category: Required
//
// There shall be no conversion to type bool.

#include <cstdint>

void f(int32_t x) {
    bool b = x;             // Non-compliant — int to bool
    (void)b;
}

// Compliant: explicit comparison
void g(int32_t x) {
    bool b = (x != 0);      // Compliant
    (void)b;
}
