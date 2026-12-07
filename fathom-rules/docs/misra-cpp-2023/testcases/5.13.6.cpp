// MISRA C++:2023 — Rule 5.13.6
// Category: Required
//
// long long literal shall use LL not L/l.

#include <cstdint>

// Non-compliant: long long using single L or l
int64_t bad1 = 1000L;        // Non-compliant — for long long
int64_t bad2 = 1000l;        // Non-compliant
int64_t bad3 = 1000U;        // Non-compliant — long long
int64_t bad4 = 1000u;        // Non-compliant

// Compliant: long long must use LL
int64_t good1 = 1000LL;
int64_t good2 = 1000ll;
uint64_t good3 = 1000ULL;

// Compliant: long (32-bit on Windows) uses single L
int32_t good4 = 100L;
