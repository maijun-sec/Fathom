// MISRA C++:2023 — Rule 15.1.4
// Category: Advisory
//
// Direct non-static data members should be initialized.

#include <cstdint>

// Non-compliant: no default member init
struct Bad {
    int32_t a;                   // Non-compliant (Advisory)
    int32_t b;                   // Non-compliant
};

// Compliant
struct Good {
    int32_t a = 0;
    int32_t b = 0;
};
