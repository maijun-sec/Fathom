// MISRA C++:2023 — Rule 8.2.8
// Category: Required
//
// Pointer to non-intptr_t integral not allowed.

#include <cstdint>

int32_t g(int32_t* p) {
    // Non-compliant: pointer to int32_t
    return reinterpret_cast<int32_t>(p);  // Non-compliant

    // Compliant: through uintptr_t
}

int32_t h(int32_t* p) {
    return static_cast<int32_t>(reinterpret_cast<std::uintptr_t>(p));  // Compliant
}
