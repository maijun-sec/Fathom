// MISRA C++:2023 — Rule 10.2.3
// Category: Required
//
// Numeric value of unscoped enum shall not be used.

#include <cstdint>

// Non-compliant: enum without fixed underlying type
enum Plain { A, B, C };

void f() {
    int32_t v = static_cast<int32_t>(A);  // Non-compliant
    (void)v;
}

// Compliant: enum class with explicit underlying type
enum class Fixed : uint8_t { X, Y, Z };

void g() {
    int32_t v = static_cast<int32_t>(Fixed::X);  // Compliant
    (void)v;
}
