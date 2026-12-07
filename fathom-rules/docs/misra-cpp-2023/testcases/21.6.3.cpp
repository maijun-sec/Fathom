// MISRA C++:2023 — Rule 21.6.3
// Category: Required
//
// Advanced memory management shall not be used.

#include <memory>
#include <iterator>
#include <cstdint>

// Non-compliant: std::allocator
std::allocator<int32_t> bad_alloc;   // Non-compliant

// Compliant: use container
void good() {
    int32_t arr[10] = {0};
    (void)arr[0];
}
