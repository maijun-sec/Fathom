// MISRA C++:2023 — Rule 8.2.9
// Category: Required
//
// typeid operand shall not be polymorphic.

#include <typeinfo>
#include <cstdint>

struct NonPoly {
    int32_t x;
};

struct Poly {
    virtual ~Poly() = default;
    virtual void f() {}
};

void f() {
    NonPoly np;
    Poly p;

    // Compliant: non-polymorphic operand
    const std::type_info& t1 = typeid(np);  // Compliant

    // Non-compliant: polymorphic operand
    const std::type_info& t2 = typeid(p);   // Non-compliant

    (void)t1;
    (void)t2;
}
