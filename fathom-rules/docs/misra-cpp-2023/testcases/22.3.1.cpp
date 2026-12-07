// MISRA C++:2023 — Rule 22.3.1
// Category: Required
//
// assert with constant-expression not allowed.

#include <cassert>
#include <cstdint>

// Non-compliant
void bad() {
    assert(true);              // Non-compliant
}

// Compliant
void good(int32_t x) {
    assert(x > 0);             // Compliant
}
