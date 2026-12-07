// MISRA C++:2023 — Rule 21.6.4
// Category: Required
//
// Sized/unsized operator delete both required.

#include <cstdint>
#include <cstddef>

// Non-compliant: only unsized defined
void operator delete(void* p) noexcept {  // Non-compliant
    std::free(p);
}

// Compliant: both
void operator delete(void* p) noexcept {
    std::free(p);
}

void operator delete[](void* p) noexcept {
    std::free(p);
}
