// MISRA C++:2023 — Rule 0.1.1
// Category: Advisory
// Analysis: Undecidable, System
//
// A value should not be unnecessarily written to a local object.

#include <cstdint>

// Non-compliant: value written to x but overwritten before any use
void f(int32_t a) {
    int32_t x = a;          // value written
    x = a + 1;              // Non-compliant — first write unnecessary
    (void)x;
}

// Non-compliant: continuous overwrite
void g(int32_t a) {
    int32_t y = a;
    y = a * 2;              // Non-compliant — initial write unused
    y = a * 3;              // Non-compliant — second write also unnecessary
    use(y);
}

extern void use(int32_t);

// Compliant: each write is used
void h(int32_t a) {
    int32_t z = a;
    use(z);
    z = a + 1;              // Compliant — used later
    use(z);
}
