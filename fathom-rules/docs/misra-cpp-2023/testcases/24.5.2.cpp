// MISRA C++:2023 — Rule 24.5.2
// Category: Required
//
// memcpy/memmove/memcmp from <cstring> shall not be used.

#include <cstring>
#include <cstdint>

// Non-compliant
int32_t bad(const int32_t* a, const int32_t* b) {
    return memcmp(a, b, sizeof(int32_t));  // Non-compliant
}

// Compliant: compare element-wise
int32_t good(int32_t a, int32_t b) {
    if (a < b) return -1;
    if (a > b) return 1;
    return 0;
}
