// MISRA C++:2023 — Rule 5.13.5
// Category: Required
//
// Lowercase l shall not be used as first char in literal suffix.

#include <cstdint>

// Non-compliant: lowercase l suffix (looks like 1)
int64_t bad1 = 100l;         // Non-compliant
uint64_t bad2 = 100ul;       // Non-compliant
int64_t bad3 = 100ll;        // Non-compliant

// Compliant: uppercase L
int64_t good1 = 100L;
int64_t good2 = 100LL;
uint64_t good3 = 100UL;
uint64_t good4 = 100ULL;
