// MISRA C++:2023 — Rule 10.2.2
// Category: Advisory
//
// Unscoped enumerations should not be declared.

#include <cstdint>

// Non-compliant: unscoped enum
enum Status {                  // Non-compliant
    OK, ERROR, PENDING
};

// Compliant: scoped enum
enum class State : uint8_t {
    Ok, Error, Pending
};
