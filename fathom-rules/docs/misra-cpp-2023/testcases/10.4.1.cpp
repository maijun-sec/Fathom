// MISRA C++:2023 — Rule 10.4.1
// Category: Required
//
// asm declaration shall not be used.

#include <cstdint>

// Non-compliant
int32_t bad() {
    int32_t x = 1;
    asm("nop");               // Non-compliant
    return x;
}

// Compliant
int32_t good() {
    return 1;
}
