// MISRA C++:2023 — Rule 11.3.1
// Category: Advisory
//
// Variables of array type should not be declared.

#include <cstdint>

// Non-compliant (Advisory)
void bad() {
    int32_t buf[10];          // Non-compliant — use std::array
    (void)buf[0];
}

// Compliant
#include <array>
void good() {
    std::array<int32_t, 10> buf{};
    (void)buf[0];
}
