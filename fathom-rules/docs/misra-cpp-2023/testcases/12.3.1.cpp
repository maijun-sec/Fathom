// MISRA C++:2023 — Rule 12.3.1
// Category: Required
//
// union shall not be used.

#include <cstdint>

// Non-compliant
union Bad {                    // Non-compliant
    int32_t i;
    float f;
};

// Compliant: use std::variant or class hierarchy
#include <variant>
using Good = std::variant<int32_t, float>;
