// MISRA C++:2023 — Rule 19.6.1
// Category: Advisory
//
// #pragma and _Pragma discouraged.

#include <cstdint>

// Non-compliant (Advisory)
#pragma once                      // Non-compliant

// Compliant
#define MY_HEADER_GUARD

int32_t main() { return 0; }
