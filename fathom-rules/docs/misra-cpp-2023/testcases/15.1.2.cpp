// MISRA C++:2023 — Rule 15.1.2
// Category: Advisory
//
// Constructors should explicitly initialize base classes.

#include <cstdint>

struct Base {
    int32_t x;
};

struct Bad : Base {
    Bad() {                     // Non-compliant — Base not initialized
    }
};

struct Good : Base {
    Good() : Base{0} {          // Compliant
    }
};
