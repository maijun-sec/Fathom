// MISRA C++:2023 — Rule 0.2.1
// Category: Advisory
// Analysis: Decidable, Single Translation Unit
//
// Variables with limited visibility should be used at least once.

#include <cstdint>

// Non-compliant: local variable never used
void f() {
    int32_t unused = 42;    // Non-compliant
    (void)unused;
}

// Compliant: variable used
void g() {
    int32_t used = 42;
    int32_t sum = used + 1;
    (void)sum;
}

// Non-compliant: counter never read
void h() {
    for (int32_t i = 0; i < 10; ++i) {
        // loop body never reads i
    }
}

// Compliant: counter used
void k() {
    int32_t acc = 0;
    for (int32_t i = 0; i < 10; ++i) {
        acc += i;
    }
    (void)acc;
}
