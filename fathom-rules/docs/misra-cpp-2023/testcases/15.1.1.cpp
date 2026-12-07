// MISRA C++:2023 — Rule 15.1.1
// Category: Required
//
// Object's dynamic type shall not be used from ctor/dtor.

#include <cstdint>

struct Base {
    virtual void f() { /* ... */ }
    virtual ~Base() = default;
    Base() {
        f();                     // Non-compliant — virtual call in ctor
    }
    ~Base() override {
        f();                     // Non-compliant — virtual call in dtor
    }
};
