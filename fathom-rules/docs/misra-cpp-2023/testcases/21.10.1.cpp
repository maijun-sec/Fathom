// MISRA C++:2023 — Rule 21.10.1
// Category: Required
//
// <cstdarg> shall not be used.

#include <cstdarg>
#include <cstdint>

// Non-compliant
int32_t bad(int32_t n, ...) {
    va_list ap;
    va_start(ap, n);
    int32_t s = 0;
    for (int32_t i = 0; i < n; ++i) {
        s += va_arg(ap, int32_t);
    }
    va_end(ap);
    return s;
}
