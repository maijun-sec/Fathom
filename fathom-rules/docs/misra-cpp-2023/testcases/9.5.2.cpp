// MISRA C++:2023 — Rule 9.5.2
// Category: Required
//
// For-range-initializer shall have at most one function call.

#include <cstdint>
#include <vector>

extern std::vector<int32_t> get_v();
extern int32_t get_n();

// Non-compliant: two calls in init
void bad() {
    for (int32_t x : get_v()) {   // only one — compliant
        (void)x;
    }
    // 多于一个调用需手动 for
}

// Compliant: single call
void good() {
    auto v = get_v();
    int32_t n = get_n();
    (void)v;
    (void)n;
}
