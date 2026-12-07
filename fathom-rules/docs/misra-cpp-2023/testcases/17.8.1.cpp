// MISRA C++:2023 — Rule 17.8.1
// Category: Required
//
// Function templates shall not be explicitly specialized.

#include <cstdint>

template <typename T>
T square(T x) { return x * x; }

// Non-compliant: explicit specialization
template <>
int32_t square<int32_t>(int32_t x) {              // Non-compliant
    return x * x;
}

int32_t main() {
    return square(2);
}
