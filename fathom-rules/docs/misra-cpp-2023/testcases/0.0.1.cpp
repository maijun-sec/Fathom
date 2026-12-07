// MISRA C++:2023 — Rule 0.0.1
// Category: Required
// Analysis: Decidable, Single Translation Unit
//
// A function shall not contain unreachable statements.

#include <cstdint>

// Non-compliant: code after return is unreachable
int32_t compute(int32_t x) {
    if (x > 0) {
        return x;
    }
    return -x;
    std::int32_t y = x * 2;  // Non-compliant — unreachable after return
    return y;
}

// Non-compliant: code after throw is unreachable
void validate(int32_t x) {
    if (x < 0) {
        throw std::invalid_argument("neg");
    }
    throw std::runtime_error("always");
    return;  // Non-compliant — unreachable after throw
}

// Compliant: only reachable code
int32_t add(int32_t a, int32_t b) {
    return a + b;
}

// Compliant: single exit point
int32_t abs_v(int32_t x) {
    if (x < 0) {
        return -x;
    }
    return x;
}
