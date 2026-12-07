// MISRA C++:2023 — Rule 8.7.2
// Category: Required
//
// Pointer subtraction only in same array.

#include <cstdint>

// Non-compliant: subtraction of two unrelated pointers
int32_t bad_sub(int32_t* p, int32_t* q) {
    return p - q;            // Non-compliant — may not be same array
}

// Compliant: same-array index subtraction
int32_t good_sub(int32_t arr[10], int32_t i, int32_t j) {
    if (i < 0 || i >= 10 || j < 0 || j >= 10) return 0;
    return &arr[i] - &arr[j];  // Compliant — same array
}
