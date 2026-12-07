// MISRA C++:2023 — Rule 13.3.4
// Category: Required
//
// Comparison of pointer-to-member only with nullptr.

#include <cstdint>

struct S {
    int32_t v = 0;
    void f() {}
};

void g() {
    S s;
    void (S::*pmf)() = &S::f;

    // Compliant: compare with nullptr
    if (pmf == nullptr) {        // Compliant
        return;
    }

    // Non-compliant: compare with another PMF
    void (S::*pmf2)() = &S::f;
    if (pmf == pmf2) {           // Non-compliant
        (void)s;
    }
}
