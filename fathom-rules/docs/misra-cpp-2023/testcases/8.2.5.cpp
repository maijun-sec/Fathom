// MISRA C++:2023 — Rule 8.2.5
// Category: Required
//
// reinterpret_cast shall not be used.

#include <cstdint>

// Non-compliant: reinterpret_cast
void f(int32_t x) {
    float* fp = reinterpret_cast<float*>(&x);  // Non-compliant
    (void)fp;
}

// Compliant: use std::bit_cast or memcpy
#include <cstring>
void g(int32_t x) {
    float f;
    std::memcpy(&f, &x, sizeof(f));  // Compliant
    (void)f;
}
