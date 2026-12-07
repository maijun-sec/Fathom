// MISRA C++:2023 — Rule 30.0.1
// Category: Required
//
// C stdio functions shall not be used.

#include <cstdio>
#include <cstdint>
#include <fstream>

// Non-compliant
int32_t bad() {
    int32_t x;
    std::scanf("%d", &x);     // Non-compliant
    return x;
}

// Compliant: streams
int32_t good(std::istream& in) {
    int32_t x;
    in >> x;
    return x;
}
