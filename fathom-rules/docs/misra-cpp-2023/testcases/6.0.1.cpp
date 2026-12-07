// MISRA C++:2023 — Rule 6.0.1
// Category: Required
//
// Block scope declarations shall not be visually ambiguous.

#include <cstdint>

// Non-compliant: declaration and function call on same line
extern int32_t f();

// Compliant
void g() {
    int32_t x = 0;          // Compliant — simple
    int32_t y = f();        // Compliant
    (void)x;
    (void)y;
}
