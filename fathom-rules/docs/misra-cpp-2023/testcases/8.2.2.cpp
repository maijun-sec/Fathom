// MISRA C++:2023 — Rule 8.2.2
// Category: Required
//
// C-style and functional notation casts shall not be used.

#include <cstdint>

void f() {
    double d = 3.14;

    // Non-compliant: C-style
    int32_t i = (int32_t)d;       // Non-compliant

    // Non-compliant: functional notation
    int32_t j = int32_t(d);       // Non-compliant

    // Compliant: named cast
    int32_t k = static_cast<int32_t>(d);  // Compliant

    (void)i;
    (void)j;
    (void)k;
}
