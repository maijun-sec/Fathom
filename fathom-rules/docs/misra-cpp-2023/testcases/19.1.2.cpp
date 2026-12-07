// MISRA C++:2023 — Rule 19.1.2
// Category: Required
//
// #else/#elif/#endif in same file as their #if.

#define X 1

// Compliant
#if X
constexpr int k = 1;
#else
constexpr int k = 0;
#endif

// Non-compliant scenario: #endif in a different file
// (illustrative — actual cross-file validation requires system analysis)
