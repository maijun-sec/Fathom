// MISRA C++:2023 — Rule 12.2.3
// Category: Required
//
// Named signed bit-field of length 1 not allowed.

#include <cstdint>

// Non-compliant: signed 1-bit named bit-field
struct Bad {
    signed int flag : 1;        // Non-compliant
};

// Compliant: unsigned
struct Good {
    uint32_t flag : 1;          // Compliant
};
