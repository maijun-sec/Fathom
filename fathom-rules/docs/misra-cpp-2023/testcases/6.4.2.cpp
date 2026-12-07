// MISRA C++:2023 — Rule 6.4.2
// Category: Required
//
// Derived class shall not conceal inherited functions.

#include <cstdint>

struct Base {
    void process();         // will be inherited
};

struct Derived : Base {
    // Non-compliant: by-name, by-signature hide without override
    void process(int32_t x);  // Non-compliant — conceals Base::process()
};

// Compliant: explicit override
struct Good : Base {
    void process() override;  // Compliant
};
