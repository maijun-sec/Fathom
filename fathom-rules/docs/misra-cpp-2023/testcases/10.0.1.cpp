// MISRA C++:2023 — Rule 10.0.1
// Category: Advisory
//
// Declaration should declare one variable.

#include <cstdint>

// Non-compliant: multiple declarators
void bad() {
    int32_t a = 0, b = 1;    // Non-compliant
    (void)a;
    (void)b;
}

// Compliant
void good() {
    int32_t a = 0;
    int32_t b = 1;
    (void)a;
    (void)b;
}
