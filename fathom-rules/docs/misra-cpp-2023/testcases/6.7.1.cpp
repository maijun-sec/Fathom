// MISRA C++:2023 — Rule 6.7.1
// Category: Required
//
// Local variables shall not have static storage duration.

#include <cstdint>

// Non-compliant: function-local static
int32_t f() {
    static int32_t counter = 0;  // Non-compliant
    return ++counter;
}

// Compliant: non-static local
int32_t g() {
    int32_t x = 0;
    return ++x;
}
