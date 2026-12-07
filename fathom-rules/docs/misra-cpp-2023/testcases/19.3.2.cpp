// MISRA C++:2023 — Rule 19.3.2
// Category: Required
//
// #x ## not allowed.

#include <cstdint>

// Non-compliant: #x ## in macro
#define STR_CONCAT(x) #x ## "!"    // Non-compliant

// Compliant: split
#define STR(x) #x
#define LITERAL(s) "!"
