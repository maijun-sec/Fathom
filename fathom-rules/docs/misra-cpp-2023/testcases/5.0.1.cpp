// MISRA C++:2023 — Rule 5.0.1
// Category: Advisory
//
// Trigraph-like sequences should not be used.

#include <cstdint>

// Non-compliant: trigraphs/digraphs
int32_t x = 0;
int32_t y = (x ??= 1);  // Non-compliant — trigraph ??=

// Compliant: explicit operators
int32_t z = (x != 0 ? 1 : 0);
