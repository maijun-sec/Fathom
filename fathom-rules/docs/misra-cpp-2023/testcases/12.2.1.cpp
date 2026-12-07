// MISRA C++:2023 — Rule 12.2.1
// Category: Advisory
//
// Bit-fields should not be declared.

#include <cstdint>

// Non-compliant (Advisory)
struct Bad {
    int32_t flag : 1;          // Non-compliant
};

// Compliant
struct Good {
    bool flag;                 // Compliant
};
