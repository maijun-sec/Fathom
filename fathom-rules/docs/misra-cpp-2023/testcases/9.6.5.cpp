// MISRA C++:2023 — Rule 9.6.5
// Category: Required
//
// Non-void function shall return a value on all paths.

#include <cstdint>

// Non-compliant: missing return on some path
int32_t abs_bad(int32_t x) {
    if (x < 0) {
        return -x;
    }                        // Non-compliant — no return when x >= 0
}

// Compliant
int32_t abs_good(int32_t x) {
    if (x < 0) {
        return -x;
    } else {
        return x;
    }
}
