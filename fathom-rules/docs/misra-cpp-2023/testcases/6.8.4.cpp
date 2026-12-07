// MISRA C++:2023 — Rule 6.8.4
// Category: Advisory
//
// Member functions returning references to *this should be ref-qualified.

#include <cstdint>
#include <utility>

struct Vec {
    int32_t data[4] = {0};

    // Non-compliant: returning ref to *this without ref-qualifier
    Vec& add_one() {         // Non-compliant
        data[0] += 1;
        return *this;
    }

    // Compliant: lvalue ref-qualified
    Vec& add_lvalue() & {
        data[0] += 1;
        return *this;
    }

    // Compliant: rvalue ref-qualified
    Vec add_rvalue() && {
        return std::move(*this);
    }
};
