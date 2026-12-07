// MISRA C++:2023 — Rule 8.1.2
// Category: Advisory
//
// Capture variables explicitly in non-transient lambda.

#include <cstdint>

int32_t g = 1;

void f() {
    int32_t x = 1;

    // Non-compliant: implicit capture
    auto bad = [=]() { return x + g; };   // Non-compliant
    (void)bad;

    // Compliant: explicit
    auto good = [x, g]() { return x + g; };  // Compliant
    (void)good;
}
