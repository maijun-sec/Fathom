// MISRA C++:2023 — Rule 5.13.3
// Category: Required
//
// Octal constants shall not be used.

#include <cstdint>

// Non-compliant: octal constants (leading 0)
int32_t bad1 = 077;          // Non-compliant — octal
int32_t bad2 = 0123;         // Non-compliant — octal
int32_t bad3 = 0u;           // Non-compliant — 0 is octal form

// Compliant: decimal
int32_t good1 = 77;
int32_t good2 = 83;

// Compliant: hex with 0x
int32_t good3 = 0x4F;
int32_t good4 = 0x7B;
