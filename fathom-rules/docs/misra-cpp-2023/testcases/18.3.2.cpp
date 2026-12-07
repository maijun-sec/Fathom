// MISRA C++:2023 — Rule 18.3.2
// Category: Required
//
// Class exception caught by const reference or reference.

#include <stdexcept>

// Non-compliant: catch by value
void bad() {
    try {
        throw std::runtime_error("e");
    } catch (std::runtime_error e) {              // Non-compliant — by value
        (void)e;
    }
}

// Compliant: catch by const reference
void good() {
    try {
        throw std::runtime_error("e");
    } catch (const std::runtime_error& e) {       // Compliant
        (void)e;
    }
}
