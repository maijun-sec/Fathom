// MISRA C++:2023 — Rule 18.5.2
// Category: Advisory
//
// Program-terminating functions should not be used.

#include <cstdlib>
#include <cstdint>

// Non-compliant
void bad() {
    abort();                                      // Non-compliant
}

void ok_terminate(int32_t code) {
    if (code < 0) {
        std::exit(1);                             // Non-compliant
    }
}

// Compliant: throw exception
void good(int32_t code) {
    if (code < 0) {
        throw std::runtime_error("bad code");
    }
}
