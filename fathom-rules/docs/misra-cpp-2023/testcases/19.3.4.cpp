// MISRA C++:2023 — Rule 19.3.4
// Category: Required
//
// Macro args should be parenthesized.

#include <cstdint>

// Non-compliant: a, b unparenthesized
#define ADD(a, b) a + b            // Non-compliant

// Compliant: parenthesized
#define ADD_OK(a, b) ((a) + (b))

int32_t main() {
    int32_t x = ADD(1, 2) * 3;     // macro expands to 1 + 2 * 3 = 7, not 9
    (void)x;
    return 0;
}
