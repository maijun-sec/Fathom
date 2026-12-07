// MISRA C++:2023 — Rule 11.6.1
// Category: Advisory
//
// All variables should be initialized.

#include <cstdint>

// Non-compliant: uninitialized
int32_t g_uninit;             // Non-compliant

void f() {
    int32_t local;            // Non-compliant (Advisory)
    (void)local;
}

// Compliant
int32_t g_init = 0;

void g() {
    int32_t local = 0;        // Compliant
    (void)local;
}
