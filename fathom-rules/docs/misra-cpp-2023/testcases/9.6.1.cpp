// MISRA C++:2023 — Rule 9.6.1
// Category: Advisory
//
// goto should not be used.

#include <cstdint>

// Non-compliant
void bad(int32_t x) {
    if (x < 0) goto end;     // Non-compliant
    // ...
    end:
    return;
}

// Compliant: structured control flow
void good(int32_t x) {
    if (x < 0) {
        return;
    }
    // ...
}
