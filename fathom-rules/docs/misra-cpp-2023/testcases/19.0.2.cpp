// MISRA C++:2023 — Rule 19.0.2
// Category: Required
//
// Function-like macros shall not be defined.

#include <cstdint>

// Non-compliant: function-like macro
#define SQR(x) ((x) * (x))     // Non-compliant

// Compliant: object-like macro
#define MAX 100                // Compliant

int32_t main() {
    int32_t a = SQR(3);
    int32_t b = MAX;
    (void)a;
    (void)b;
    return 0;
}
