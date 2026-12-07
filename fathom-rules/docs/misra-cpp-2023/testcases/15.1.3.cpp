// MISRA C++:2023 — Rule 15.1.3
// Category: Required
//
// Single-argument constructor / conversion shall be explicit.

#include <cstdint>

// Non-compliant
struct Bad {
    Bad(int32_t x) {}            // Non-compliant — implicit conversion
};

void f() {
    Bad b = 1;                   // implicit conversion
    (void)b;
}

// Compliant
struct Good {
    explicit Good(int32_t x) {}  // Compliant
};

void g() {
    Good g1{1};                  // explicit
    Good g2(1);
    (void)g1;
    (void)g2;
}
