// MISRA C++:2023 — Rule 18.3.1
// Category: Advisory
//
// At least one catch-all handler.

#include <stdexcept>

// Non-compliant: only specific catch
void bad() {
    try {
        // ...
    } catch (const std::runtime_error&) {
        // no catch-all
    }
}

// Compliant: catch-all
void good() {
    try {
        // ...
    } catch (const std::runtime_error&) {
    } catch (...) {
    }
}
