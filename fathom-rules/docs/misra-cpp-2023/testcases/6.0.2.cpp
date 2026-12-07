// MISRA C++:2023 — Rule 6.0.2
// Category: Advisory
//
// Array with external linkage should have explicit size.

#include <cstdint>

// Non-compliant: extern array without size
extern int32_t buffer[];   // Non-compliant

// Compliant: extern with size
extern int32_t sized_buffer[128];

// Compliant: const local array (no external linkage)
void f() {
    int32_t local[16] = {0};
    (void)local[0];
}
