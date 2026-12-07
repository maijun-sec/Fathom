// MISRA C++:2023 — Rule 9.2.1
// Category: Required
//
// Cast shall not be an expression statement.

#include <cstdint>

extern int32_t get_int();

// Non-compliant: cast as expression statement
void bad() {
    (void)get_int();
    static_cast<void>(get_int());  // Non-compliant
}

// Compliant
void good() {
    int32_t x = get_int();   // Compliant
    (void)x;
}
