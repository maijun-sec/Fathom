// MISRA C++:2023 — Rule 21.2.4
// Category: Required
//
// offsetof shall not be used.

#include <cstddef>
#include <cstdint>

struct S { int32_t a; int32_t b; };

// Non-compliant
size_t bad() {
    return offsetof(S, b);   // Non-compliant
}
