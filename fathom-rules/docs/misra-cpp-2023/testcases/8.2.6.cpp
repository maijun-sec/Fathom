// MISRA C++:2023 — Rule 8.2.6
// Category: Required
//
// Integral/enum/void* shall not be cast to pointer.

#include <cstdint>

void f() {
    int32_t addr = 0x1000;

    // Non-compliant: integer to pointer
    int32_t* p = reinterpret_cast<int32_t*>(addr);  // Non-compliant
    (void)p;
}

// Compliant: use uintptr_t intermediary
void g() {
    std::uintptr_t addr = 0x1000;
    void* v = reinterpret_cast<void*>(addr);  // pointer to pointer ok
    int32_t* p = static_cast<int32_t*>(v);     // Compliant
    (void)p;
}
