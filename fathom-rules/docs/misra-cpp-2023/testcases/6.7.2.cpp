// MISRA C++:2023 — Rule 6.7.2
// Category: Required
//
// Global variables shall not be used.

#include <cstdint>

// Non-compliant: mutable global
int32_t g_state = 0;       // Non-compliant

// Compliant: const global
const int32_t g_limit = 100;  // Compliant

// Non-compliant: global pointer
int32_t* g_ptr = nullptr;  // Non-compliant

// Compliant: encapsulate as namespace-scoped constant
namespace cfg {
    constexpr int32_t kMaxSize = 1024;
}
