// MISRA C++:2023 — Rule 6.8.1
// Category: Required
//
// Object shall not be accessed outside of its lifetime.

#include <cstdint>
#include <memory>

// Non-compliant: use after free
int32_t* dangling_raw() {
    int32_t* p = new int32_t(42);
    delete p;
    return p;               // Non-compliant — p lifetime ended
}

// Non-compliant: use-after-move then read
void use_after_move() {
    int32_t x = 1;
    int32_t y = static_cast<int32_t&&>(x);  // x moved-from
    (void)x;                // Non-compliant — use of moved-from
}

// Compliant: smart pointer
std::unique_ptr<int32_t> safe_ptr() {
    return std::make_unique<int32_t>(42);
}
