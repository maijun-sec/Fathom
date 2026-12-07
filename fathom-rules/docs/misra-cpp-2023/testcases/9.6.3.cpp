// MISRA C++:2023 — Rule 9.6.3
// Category: Required
//
// goto shall jump to a later label.

#include <cstdint>

void f() {
    int32_t x = 1;
    (void)x;
    later:
    return;
    // Non-compliant: backward goto
    if (x > 0) goto later;    // Non-compliant — backward
}
