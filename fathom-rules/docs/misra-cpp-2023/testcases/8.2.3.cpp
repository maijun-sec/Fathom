// MISRA C++:2023 — Rule 8.2.3
// Category: Required
//
// Cast shall not remove const/volatile.

#include <cstdint>

void f(const int32_t* p) {
    // Non-compliant: const_cast
    int32_t* q = const_cast<int32_t*>(p);  // Non-compliant
    (void)q;

    // Non-compliant: static_cast removing const
    int32_t* r = static_cast<int32_t*>(p);  // Non-compliant
    (void)r;
}

void g(const int32_t& x) {
    // Compliant: no cast
    const int32_t& y = x;
    (void)y;
}
