// MISRA C++:2023 — Rule 7.0.4
// Category: Required
//
// Bitwise / shift operators on signed types are inappropriate.

#include <cstdint>

// Non-compliant: bitwise on signed int
int32_t bad_and(int32_t a, int32_t b) {
    return a & b;           // Non-compliant
}

// Non-compliant: shift on signed
int32_t bad_shl(int32_t x) {
    return x << 1;          // Non-compliant
}

// Compliant: use unsigned
uint32_t good_and(uint32_t a, uint32_t b) {
    return a & b;           // Compliant
}

uint32_t good_shl(uint32_t x) {
    return x << 1;          // Compliant
}
