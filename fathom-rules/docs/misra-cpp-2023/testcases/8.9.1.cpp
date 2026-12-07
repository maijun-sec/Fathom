// MISRA C++:2023 — Rule 8.9.1
// Category: Required
//
// Relational operators on pointer type (except same array).

#include <cstdint>

// Non-compliant: comparing unrelated pointers
int32_t bad_cmp(int32_t* p, int32_t* q) {
    return p < q;            // Non-compliant
}

// Compliant: only compare to nullptr
int32_t good_cmp(int32_t* p) {
    return p == nullptr;     // Compliant
}
