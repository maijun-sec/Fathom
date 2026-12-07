// MISRA C++:2023 — Rule 7.11.1
// Category: Required
//
// nullptr shall be the only form of the null-pointer-constant.

#include <cstddef>
#include <cstdint>

// Non-compliant: 0 as null pointer
void bad1() {
    int32_t* p = 0;         // Non-compliant
    (void)p;
}

// Non-compliant: NULL
#define NULL 0
void bad2() {
    int32_t* p = NULL;      // Non-compliant
    (void)p;
}

// Compliant
void good() {
    int32_t* p = nullptr;   // Compliant
    (void)p;
}
