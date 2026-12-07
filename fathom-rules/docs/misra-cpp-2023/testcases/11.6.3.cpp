// MISRA C++:2023 — Rule 11.6.3
// Category: Required
//
// Implicit enum values shall be unique.

#include <cstdint>

// Non-compliant: A == C implicitly (both 0)
enum class Dup : uint8_t {    // Note: enum class still has implicit values
    A, B = 5, C, D = 5
};

void f() {
    int32_t v = static_cast<int32_t>(Dup::A);
    int32_t w = static_cast<int32_t>(Dup::C);
    (void)v;
    (void)w;
}

// Compliant: explicit values
enum class Unique : uint8_t {
    A, B, C, D
};
