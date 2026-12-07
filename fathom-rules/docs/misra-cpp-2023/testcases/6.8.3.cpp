// MISRA C++:2023 — Rule 6.8.3
// Category: Required
//
// Shall not store address of automatic object in longer-lived object.

#include <cstdint>

int32_t* g_long_lived_ptr = nullptr;  // global: longer lifetime

// Non-compliant: store address of local in global
void bad() {
    int32_t local = 42;
    g_long_lived_ptr = &local;   // Non-compliant
}

// Compliant: heap allocation
void good() {
    g_long_lived_ptr = new int32_t(42);
}
