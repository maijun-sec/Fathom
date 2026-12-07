// MISRA C++:2023 — Rule 16.5.1
// Category: Required
//
// && and || shall not be overloaded.

#include <cstdint>

struct Bad {
    int32_t v = 0;
    // Non-compliant: overload of &&
    bool operator&&(const Bad& other) const {  // Non-compliant
        return v != 0 && other.v != 0;
    }
};

struct Good {
    int32_t v = 0;
    bool both_nonzero(const Good& other) const {  // Compliant
        return v != 0 && other.v != 0;
    }
};
