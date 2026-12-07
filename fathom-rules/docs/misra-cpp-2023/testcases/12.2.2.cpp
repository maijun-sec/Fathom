// MISRA C++:2023 — Rule 12.2.2
// Category: Required
//
// Bit-field type shall be appropriate.

#include <cstdint>

// Non-compliant: signed int bit-field
struct Bad {
    signed int flag : 1;        // Non-compliant
};

// Compliant: unsigned or bool
struct Good {
    uint32_t flag : 1;          // Compliant
    bool ready : 1;             // Compliant
};
