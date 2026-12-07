// MISRA C++:2023 — Rule 6.9.2
// Category: Advisory
//
// Standard short/long integer types should not be used.

#include <cstdint>

// Non-compliant: short type
short a;                    // Non-compliant
long b;                     // Non-compliant
long long c;                // Non-compliant
unsigned short d;           // Non-compliant
unsigned long e;            // Non-compliant
unsigned long long f;       // Non-compliant

// Compliant: stdint.h types
int16_t a2;
int32_t b2;
int64_t c2;
uint16_t d2;
uint32_t e2;
uint64_t f2;
