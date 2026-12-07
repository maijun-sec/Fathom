// MISRA C++:2023 — Rule 8.2.1
// Category: Required
//
// Virtual base class shall only be cast to derived via dynamic_cast.

#include <cstdint>

struct Base { virtual ~Base() = default; };
struct Mid : virtual Base {};
struct Derived : Mid { int32_t v = 1; };

void f(Base* b) {
    // Non-compliant: static_cast on virtual base
    auto* d = static_cast<Derived*>(b);    // Non-compliant
    (void)d;

    // Compliant: dynamic_cast
    auto* d2 = dynamic_cast<Derived*>(b);  // Compliant
    (void)d2;
}
