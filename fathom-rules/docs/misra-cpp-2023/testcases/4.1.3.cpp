// MISRA C++:2023 — Rule 4.1.3
// Category: Required
// Analysis: Undecidable, System
//
// There shall be no occurrence of undefined or critical unspecified behaviour.

#include <cstdint>
#include <cstring>

// Non-compliant: signed integer overflow is UB
int32_t signed_overflow(int32_t a, int32_t b) {
    return a + b;            // Non-compliant if a + b > INT32_MAX
}

// Non-compliant: shift by negative or >= width
int32_t shift_bad(int32_t x, int32_t n) {
    return x << n;           // Non-compliant — n unchecked
}

// Non-compliant: null pointer dereference
int32_t deref_bad(int32_t* p) {
    return *p;               // Non-compliant if p == nullptr
}

// Non-compliant: out-of-bounds access
int32_t oob(int32_t* arr, int32_t i) {
    return arr[i];           // Non-compliant — i unchecked
}

// Non-compliant: strict aliasing violation
float alias_violation(int32_t x) {
    return *(float*)&x;      // Non-compliant
}

// Compliant: bounds check
int32_t safe_index(const int32_t* arr, int32_t i, int32_t len) {
    if (i < 0 || i >= len) return 0;
    return arr[i];
}

// Compliant: shift with mask
int32_t shift_safe(int32_t x, int32_t n) {
    if (n < 0 || n >= 32) return 0;
    return x << n;
}
