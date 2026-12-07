// MISRA C++:2023 — Rule 5.10.1
// Category: Required
//
// User-defined identifiers shall have an appropriate form.

#include <cstdint>

// Non-compliant: leading double underscore (reserved)
int32_t __bad = 0;           // Non-compliant

// Non-compliant: underscore + uppercase (reserved)
int32_t _Bad = 1;            // Non-compliant

// Non-compliant: very long name (some compilers limit to 31)
int32_t this_is_a_very_long_identifier_name_that_exceeds_thirty_one_chars = 2;  // Non-compliant

// Compliant: ordinary name
int32_t counter = 0;

// Compliant: leading underscore + lowercase is allowed
int32_t _counter = 0;
