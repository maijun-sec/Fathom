// MISRA C++:2023 — Rule 9.5.1
// Category: Advisory
//
// Legacy for statement should be simple.

#include <cstdint>

extern int32_t get_next();

// Non-compliant: function call in for
void bad() {
    for (int32_t i = get_next(); i > 0; i = get_next()) {  // Non-compliant
        (void)i;
    }
}

// Compliant
void good() {
    int32_t i = get_next();
    while (i > 0) {
        (void)i;
        i = get_next();
    }
}
