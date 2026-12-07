// MISRA C++:2023 — Rule 5.13.1
// Category: Required
//
// Within character/string literals, \ shall only be used for defined escapes.

#include <cstdint>

// Non-compliant: undefined escape in character literal
int32_t bad1 = '\z';         // Non-compliant — \z not defined

// Non-compliant: undefined escape in string literal
const char* bad2 = "hello\q";  // Non-compliant

// Compliant: defined escapes
int32_t good1 = '\n';
int32_t good2 = '\t';
const char* good3 = "hello\n";
