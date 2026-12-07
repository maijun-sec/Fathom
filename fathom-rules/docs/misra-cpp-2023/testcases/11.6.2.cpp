// MISRA C++:2023 — Rule 11.6.2
// Category: Mandatory
//
// Value of object must not be read before set.

#include <cstdint>

// Non-compliant: read before write
int32_t bad() {
    int32_t x;                // uninitialized
    return x;                 // Non-compliant
}

// Compliant
int32_t good() {
    int32_t x = 0;
    return x;
}
