// MISRA C++:2023 — Rule 18.1.1
// Category: Required
//
// Exception object shall not have pointer type.

#include <stdexcept>
#include <cstdint>

extern int32_t* get_resource();

void bad() {
    int32_t* p = get_resource();
    if (p == nullptr) {
        throw p;                                 // Non-compliant — throw of pointer
    }
}

void good() {
    int32_t* p = get_resource();
    if (p == nullptr) {
        throw std::runtime_error("null");         // Compliant
    }
}
