// MISRA C++:2023 — Rule 10.2.1
// Category: Required
//
// Enumeration shall have explicit underlying type.

#include <cstdint>

// Non-compliant: enum without underlying type
enum Color_bad {              // Non-compliant
    RED, GREEN, BLUE
};

// Compliant
enum class Color_good : uint8_t {
    Red, Green, Blue
};
