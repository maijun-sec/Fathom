// MISRA C++:2023 — Rule 21.2.3
// Category: Required
//
// system() shall not be used.

#include <cstdlib>
#include <cstdint>

// Non-compliant
void bad() {
    system("ls");            // Non-compliant
}

// Compliant
void good() {
    // do not call system
}
