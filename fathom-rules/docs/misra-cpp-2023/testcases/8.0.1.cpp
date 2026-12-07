// MISRA C++:2023 — Rule 8.0.1
// Category: Advisory
//
// Parentheses should make precedence explicit.

#include <cstdint>

int32_t a = 1;
int32_t b = 2;
int32_t c = 3;

// Non-compliant: mixed precedence hard to read
int32_t bad() {
    return a + b * c;       // Non-compliant — ambiguous
}

// Compliant: parenthesized
int32_t good() {
    return (a + b) * c;     // Compliant
}
