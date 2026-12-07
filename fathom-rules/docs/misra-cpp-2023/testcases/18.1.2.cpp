// MISRA C++:2023 — Rule 18.1.2
// Category: Required
//
// Empty throw only inside catch handler.

#include <stdexcept>

// Non-compliant: rethrow outside catch
void bad() {
    try {
        throw std::runtime_error("x");
    } catch (const std::exception&) {
        // rethrow in handler — compliant
    }
    throw;                                        // Non-compliant — outside catch
}

void good() {
    try {
        throw std::runtime_error("x");
    } catch (const std::exception&) {
        throw;                                    // Compliant
    }
}
