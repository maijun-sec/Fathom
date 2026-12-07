// MISRA C++:2023 — Rule 7.0.3
// Category: Required
//
// The numerical value of a character shall not be used.

#include <cstdint>

// Non-compliant: char to int
int32_t bad() {
    char c = 'A';
    return c + 1;           // Non-compliant — char used in arithmetic
}

// Compliant
int32_t good() {
    char c = 'A';
    return static_cast<int32_t>(c) + 1;  // Compliant — explicit
}
