// MISRA C++:2023 — Rule 19.3.1
// Category: Advisory
//
// # and ## discouraged.

#include <cstdint>

// Non-compliant (Advisory): # and ##
#define CONCAT(a, b) a ## b         // Non-compliant

// Compliant: regular macro
#define MAX 100                     // Compliant

int32_t main() {
    int32_t CONCAT(x, y) = 1;       // expands to int32_t xy = 1;
    (void)CONCAT(x, y);
    return MAX;
}
