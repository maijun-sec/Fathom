// MISRA C++:2023 — Rule 19.0.1
// Category: Required
//
// First-#-token shall be a valid preprocessing directive.

#include <cstdint>

// Non-compliant: invalid directive-like line (handled by parser warning)

// Compliant
#define MAX 100
#if MAX > 50
constexpr int32_t limit = MAX;
#else
constexpr int32_t limit = 50;
#endif
