// MISRA C++:2023 — Rule 8.2.10
// Category: Required
//
// Functions shall not call themselves (no recursion).

#include <cstdint>

// Non-compliant: direct recursion
int32_t fact_bad(int32_t n) {
    if (n <= 1) return 1;
    return n * fact_bad(n - 1);  // Non-compliant
}

// Non-compliant: indirect recursion (a -> b -> a)
int32_t a(int32_t);
int32_t b(int32_t x) {
    if (x <= 0) return 0;
    return a(x - 1);  // calls a, which calls b
}
int32_t a(int32_t x) {
    return b(x);      // Non-compliant (cycle)
}

// Compliant: iterative
int32_t fact_good(int32_t n) {
    int32_t r = 1;
    for (int32_t i = 2; i <= n; ++i) r *= i;
    return r;
}
