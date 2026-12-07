// MISRA C++:2023 — Rule 23.11.1
// Category: Advisory
//
// Raw pointer constructors of shared_ptr/unique_ptr discouraged.

#include <memory>
#include <cstdint>

// Non-compliant (Advisory)
std::shared_ptr<int32_t> bad() {
    return std::shared_ptr<int32_t>(new int32_t(1));   // Non-compliant
}

// Compliant
std::shared_ptr<int32_t> good() {
    return std::make_shared<int32_t>(1);
}
