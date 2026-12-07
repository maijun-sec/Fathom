// MISRA C++:2023 — Rule 6.2.4
// Category: Required
//
// Header file shall not contain non-inline external-linkage definitions.

// This file is a header; for the purpose of self-test it is .cpp but the
// rule would apply if file extension is .h / .hpp / .hxx.
#include <cstdint>

// Non-compliant: non-inline function definition in "header"
int32_t noninline_in_header() {  // Non-compliant
    return 1;
}

// Compliant: inline
inline int32_t inline_in_header() {
    return 2;
}
