// MISRA C++:2023 — Rule 8.18.2
// Category: Advisory
//
// Result of assignment operator should not be used.

#include <cstdint>

int32_t g_x = 0;

// Non-compliant: assignment in if
void bad() {
    if (g_x = 1) {           // Non-compliant — should be ==
    }
}

// Compliant
void good() {
    if (g_x == 1) {          // Compliant
    }
}
