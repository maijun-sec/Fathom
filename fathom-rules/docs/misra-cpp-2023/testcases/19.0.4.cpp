// MISRA C++:2023 — Rule 19.0.4
// Category: Advisory
//
// #undef should only be used for macros defined in the same file.

#include <cstdint>

#define LOCAL 1

// Compliant
#undef LOCAL

// Non-compliant: undef without prior define
#undef SOMETHING_FROM_OTHER_HEADER    // Non-compliant (Advisory)

int32_t main() { return 0; }
