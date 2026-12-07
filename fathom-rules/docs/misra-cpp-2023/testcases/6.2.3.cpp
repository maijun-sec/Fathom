// MISRA C++:2023 — Rule 6.2.3
// Category: Required
//
// Source code used to implement an entity shall appear only once.

#include <cstdint>

// Compliant: single definition
int32_t compute() {
    return 42;
}

// Non-compliant: same function body duplicated (intentionally in this testcase)
// Note: tool should detect multiple definitions of the same symbol within TU

// Compliant: inline function (header only)
inline int32_t twice(int32_t x) {
    return x * 2;
}
