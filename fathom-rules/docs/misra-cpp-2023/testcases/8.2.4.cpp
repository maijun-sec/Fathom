// MISRA C++:2023 — Rule 8.2.4
// Category: Required
//
// No cast between function pointer and other type.

#include <cstdint>

void f(int32_t) {}

void g() {
    using Fn = void(*)(int32_t);
    // Non-compliant: function pointer to void*
    void* p = reinterpret_cast<void*>(&f);  // Non-compliant
    (void)p;

    // Compliant: function pointer to function pointer
    Fn fp = &f;  // Compliant
    fp(42);
}
