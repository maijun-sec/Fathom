// MISRA C++:2023 — Rule 9.4.2
// Category: Required
//
// Switch structure shall be appropriate.

#include <cstdint>

// Non-compliant: case falls through without break
int32_t bad(int32_t x) {
    switch (x) {
    case 0: x = 10;          // Non-compliant — falls through
    case 1: return x;        // ...
    default: return -1;
    }
}

// Compliant: each case ends with break/return
int32_t good(int32_t x) {
    switch (x) {
    case 0: x = 10; break;   // Compliant
    case 1: return x;
    default: return -1;
    }
}
