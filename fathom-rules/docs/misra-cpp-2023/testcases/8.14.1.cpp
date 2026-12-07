// MISRA C++:2023 — Rule 8.14.1
// Category: Advisory
//
// RHS of && / || should not have persistent side effects.

#include <cstdint>

int32_t g_count = 0;
bool f() { return true; }

void f1() {
    // Non-compliant: side effect in RHS
    if (f() || (++g_count, false)) {  // Non-compliant
        // ...
    }
}

// Compliant: explicit conditional
void g1() {
    bool first = f();
    if (first || ++g_count > 0) {  // Compliant
        // ...
    }
}
