// MISRA C++:2023 — Directive 0.3.2
// Category: Required (Directive)
// Analysis: Undecidable, System
//
// A function call shall not violate the function's preconditions.

#include <cstdint>
#include <cstring>

// Non-compliant: division where divisor may be zero
int32_t unsafe_div(int32_t a, int32_t b) {
    return a / b;           // Non-compliant — b may be 0
}

// Non-compliant: array index may be out of bounds
int32_t unsafe_index(const int32_t* arr, int32_t idx) {
    return arr[idx];        // Non-compliant — idx unchecked
}

// Non-compliant: pointer may be null
int32_t unsafe_deref(int32_t* p) {
    return *p;              // Non-compliant — p may be null
}

// Non-compliant: memcpy with size from untrusted source
void unsafe_copy(void* dst, const void* src, int32_t n) {
    std::memcpy(dst, src, n);  // Non-compliant — n unchecked
}

// Compliant: preconditions checked
int32_t safe_div(int32_t a, int32_t b) {
    if (b == 0) {
        return 0;
    }
    return a / b;
}

// Compliant: bounds check
int32_t safe_index(const int32_t* arr, int32_t idx, int32_t len) {
    if (idx < 0 || idx >= len) {
        return 0;
    }
    return arr[idx];
}
