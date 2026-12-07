// MISRA C++:2023 — Rule 8.3.2
// Category: Advisory
//
// Built-in unary + shall not be used.

#include <cstdint>

int32_t f(int32_t x) {
    // Non-compliant
    return +x;               // Non-compliant
}

// Compliant
int32_t g(int32_t x) {
    return x;                // Compliant
}
