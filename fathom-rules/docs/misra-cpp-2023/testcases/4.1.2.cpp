// MISRA C++:2023 — Rule 4.1.2
// Category: Advisory
// Analysis: Decidable, Single Translation Unit
//
// Deprecated features should not be used.

#include <cstdint>
#include <memory>
#include <algorithm>
#include <vector>

// Non-compliant: std::auto_ptr was deprecated in C++11, removed in C++17
void use_auto_ptr_bad() {
    std::auto_ptr<int32_t> p(new int32_t(42));  // Non-compliant
}

// Non-compliant: std::random_shuffle removed in C++17
void shuffle_bad(std::vector<int32_t>& v) {
    std::random_shuffle(v.begin(), v.end());     // Non-compliant
}

// Non-compliant: dynamic exception specification deprecated
void may_throw() throw(int32_t) {                 // Non-compliant
}

// Compliant: std::unique_ptr
void use_unique_ptr_good() {
    std::unique_ptr<int32_t> p(new int32_t(42));
}

// Compliant: std::shuffle with RNG
void shuffle_good(std::vector<int32_t>& v) {
    std::shuffle(v.begin(), v.end(), std::mt19937{42});
}

// Compliant: noexcept instead of throw()
void no_throw() noexcept {
}
