// MISRA C++:2023 — Rule 8.7.1
// Category: Required
//
// Pointer arithmetic shall not form an invalid pointer.

#include <cstdint>

// Non-compliant: pointer + int
int32_t* bad_offset(int32_t* p, int32_t n) {
    return p + n;            // Non-compliant — may form invalid pointer
}

// Non-compliant: array index with computed offset
int32_t bad_idx(int32_t* p, int32_t i) {
    return *(p + i);         // Non-compliant
}

// Compliant: array indexing
int32_t good_idx(int32_t arr[10], int32_t i) {
    if (i < 0 || i >= 10) return 0;
    return arr[i];
}
