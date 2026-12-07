// MISRA C++:2023 — Rule 21.6.2
// Category: Required
//
// Dynamic memory shall be managed automatically.

#include <cstdint>
#include <memory>

// Non-compliant: raw new/delete
int32_t* bad_alloc() {
    int32_t* p = new int32_t(1);
    delete p;
    return new int32_t(2);   // Non-compliant
}

// Compliant: RAII
std::unique_ptr<int32_t> good_alloc() {
    return std::make_unique<int32_t>(1);
}
