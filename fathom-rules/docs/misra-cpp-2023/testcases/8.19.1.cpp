// MISRA C++:2023 — Rule 8.19.1
// Category: Advisory
//
// Comma operator should not be used.

#include <cstdint>

// Non-compliant: comma in for
void bad() {
    for (int32_t i = 0, j = 0; i < 10; ++i, ++j) {  // Non-compliant (the ++ part)
        (void)i;
        (void)j;
    }
}

// Compliant: split into two statements
void good() {
    for (int32_t i = 0; i < 10; ++i) {
        (void)i;
    }
}
