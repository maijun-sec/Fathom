// MISRA C++:2023 — Rule 7.11.3
// Category: Required
//
// Function-to-pointer conversion only in appropriate contexts.

#include <cstdint>

extern void takes_fn(void (*fn)(int32_t));

void target(int32_t x);

void f() {
    // Non-compliant: function used directly (decays to pointer) in non-call position
    void* p = (void*)&target;        // Non-compliant
    (void)p;

    // Compliant: in call / initialization
    takes_fn(&target);               // Compliant — & explicitly
}
