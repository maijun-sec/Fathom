// MISRA C++:2023 — Rule 11.3.2
// Category: Advisory
//
// Object declaration at most two levels of pointer indirection.

#include <cstdint>

// Non-compliant
int32_t*** bad;               // Non-compliant — 3 levels

// Compliant
int32_t** ok_two;              // Compliant — 2 levels
