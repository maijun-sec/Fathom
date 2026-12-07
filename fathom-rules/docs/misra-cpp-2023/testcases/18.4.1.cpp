// MISRA C++:2023 — Rule 18.4.1
// Category: Required
//
// No-throw functions shall be noexcept.

#include <cstdint>
#include <utility>

// Non-compliant: swap without noexcept
struct Bad {
    int32_t v = 0;
    void swap(Bad& other) {                       // Non-compliant
        std::swap(v, other.v);
    }
};

// Compliant
struct Good {
    int32_t v = 0;
    void swap(Good& other) noexcept {             // Compliant
        std::swap(v, other.v);
    }
};
