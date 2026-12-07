// MISRA C++:2023 — Rule 9.4.1
// Category: Required
//
// if/else if chain shall be terminated with else.

#include <cstdint>

// Non-compliant: missing final else
int32_t classify(int32_t x) {
    if (x > 0) {
        return 1;
    } else if (x < 0) {
        return -1;
    }                        // Non-compliant — no else
    return 0;
}

// Compliant
int32_t classify_good(int32_t x) {
    if (x > 0) {
        return 1;
    } else if (x < 0) {
        return -1;
    } else {
        return 0;
    }
}
