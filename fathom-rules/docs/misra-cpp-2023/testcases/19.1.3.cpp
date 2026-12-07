// MISRA C++:2023 — Rule 19.1.3
// Category: Required
//
// Identifiers in #if shall be defined prior.

#define A 1

// Compliant
#if A
constexpr int k = 1;
#endif

// Non-compliant: B not defined
#if B                               // Non-compliant
constexpr int j = 2;
#endif
