// MISRA C++:2023 — Rule 13.3.1
// Category: Required
//
// Virtual member function shall use override/final.

#include <cstdint>

struct Base {
    virtual void f();            // base virtual
};

struct Bad : Base {
    void f();                    // Non-compliant — missing override
};

struct Good : Base {
    void f() override;           // Compliant
    void g() final;              // Compliant
};
