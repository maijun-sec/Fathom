// MISRA C++:2023 — Rule 6.2.1
// Category: Required
//
// One-definition rule shall not be violated.

#include <cstdint>

// Non-compliant: function defined twice in same TU
int32_t dup() {            // Non-compliant (also present below)
    return 1;
}

int32_t dup() {            // Non-compliant — duplicate definition
    return 2;
}

// Compliant: inline in header (only one definition)
inline int32_t only_one() {
    return 42;
}
