// MISRA C++:2023 — Rule 19.1.1
// Category: Required
//
// defined preprocessor operator used appropriately.

#define FOO 1

// Compliant
#if defined(FOO)
constexpr int k = 1;
#else
constexpr int k = 0;
#endif

// Non-compliant: defined without parentheses
#if defined FOO                   // Non-compliant
constexpr int j = 2;
#endif
