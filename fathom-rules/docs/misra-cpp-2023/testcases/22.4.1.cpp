// MISRA C++:2023 — Rule 22.4.1
// Category: Required
//
// Only zero may be assigned to errno.

#include <cerrno>
#include <cstdint>

// Non-compliant
void bad() {
    errno = 1;                 // Non-compliant
}

// Compliant
void good() {
    errno = 0;
}
