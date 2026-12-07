// MISRA C++:2023 — Rule 8.3.1
// Category: Advisory
//
// Unary - on unsigned.

#include <cstdint>

// Non-compliant
uint32_t bad(uint32_t x) {
    return -x;               // Non-compliant — result well-defined but suspicious
}

// Compliant
int32_t good(uint32_t x) {
    return -static_cast<int32_t>(x);  // Compliant
}
