// MISRA C++:2023 — Rule 9.3.1
// Category: Required
//
// Body of iteration/selection statement shall be compound.

#include <cstdint>

// Non-compliant: if without braces
void bad(int32_t x) {
    if (x > 0)
        x = 0;                // Non-compliant
}

// Non-compliant: for without braces
void bad2() {
    for (int32_t i = 0; i < 10; ++i)
        ;                     // Non-compliant — but admissible as ';'
}

// Compliant
void good(int32_t x) {
    if (x > 0) {
        x = 0;
    }
    for (int32_t i = 0; i < 10; ++i) {
        (void)i;
    }
}
