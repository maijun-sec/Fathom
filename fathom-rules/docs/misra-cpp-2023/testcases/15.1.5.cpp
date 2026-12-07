// MISRA C++:2023 — Rule 15.1.5
// Category: Required
//
// Initializer-list ctor shall be the only ctor.

#include <cstdint>
#include <initializer_list>

// Non-compliant
struct Bad {
    Bad() {}                      // Non-compliant — has default ctor too
    Bad(std::initializer_list<int32_t>) {}
};

// Compliant: only init-list
struct Good {
    Good(std::initializer_list<int32_t>) {}
};
