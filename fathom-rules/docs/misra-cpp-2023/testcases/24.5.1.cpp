// MISRA C++:2023 — Rule 24.5.1
// Category: Required
//
// <cctype> and <cwctype> shall not be used.

#include <cctype>
#include <cstdint>

// Non-compliant
int32_t bad(int32_t c) {
    return isdigit(c);         // Non-compliant — locale-dependent
}

// Compliant: explicit char-range check
int32_t good(int32_t c) {
    return c >= '0' && c <= '9';
}
