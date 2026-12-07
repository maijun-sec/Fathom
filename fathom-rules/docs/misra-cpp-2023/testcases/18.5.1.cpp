// MISRA C++:2023 — Rule 18.5.1
// Category: Advisory
//
// noexcept function shall not throw.

#include <stdexcept>

// Non-compliant: noexcept function throws
void bad() noexcept {                            // Non-compliant
    throw std::runtime_error("e");                // std::terminate
}

// Compliant
void good() noexcept {                            // Compliant
    // no throw
}
