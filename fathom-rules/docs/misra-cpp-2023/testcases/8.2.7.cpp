// MISRA C++:2023 — Rule 8.2.7
// Category: Advisory
//
// Pointer to integral cast should be avoided.

#include <cstdint>

int32_t g(int32_t* p) {
    // Non-compliant (Advisory): pointer to int
    return reinterpret_cast<int32_t>(p);  // Non-compliant
}

// Compliant: use uintptr_t
int32_t h(int32_t* p) {
    return static_cast<int32_t>(reinterpret_cast<std::uintptr_t>(p));  // Compliant
}
