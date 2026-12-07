// MISRA C++:2023 — Rule 5.13.4
// Category: Required
//
// Unsigned integer literals shall be appropriately suffixed.

#include <cstdint>

// Non-compliant: large values without u/U suffix
uint32_t bad1 = 4294967295;  // Non-compliant — would be signed long in some contexts
uint64_t bad2 = 1;           // Non-compliant — value won't fit without U

// Compliant: suffixed
uint32_t good1 = 4294967295U;
uint64_t good2 = 1U;
uint64_t good3 = 1ULL;

// Compliant: int values don't need suffix
int32_t good4 = 42;
