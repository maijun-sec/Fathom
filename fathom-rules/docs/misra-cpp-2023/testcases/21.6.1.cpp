// MISRA C++:2023 — Rule 21.6.1
// Category: Advisory
//
// Dynamic memory should not be used.

#include <cstdint>
#include <cstddef>

// Non-compliant (Advisory)
int32_t* bad() {
    return new int32_t[10];  // Non-compliant
}

// Compliant: stack array
int32_t good(int32_t (&out)[10]) {
    for (int32_t i = 0; i < 10; ++i) out[i] = 0;
    return 10;
}
