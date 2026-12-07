// MISRA C++:2023 — Rule 8.1.1
// Category: Required
//
// Non-transient lambda shall not implicitly capture this.

#include <cstdint>
#include <functional>

struct S {
    int32_t x = 0;

    // Non-compliant: implicit this capture, stored
    std::function<int32_t()> make_callback_bad() {
        return [=]() { return x; };  // Non-compliant
    }

    // Compliant: explicit this capture
    std::function<int32_t()> make_callback_good() {
        return [this]() { return x; };  // Compliant
    }
};
