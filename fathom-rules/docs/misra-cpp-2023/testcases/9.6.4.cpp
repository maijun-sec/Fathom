// MISRA C++:2023 — Rule 9.6.4
// Category: Required
//
// [[noreturn]] function shall not return.

#include <cstdint>

// Non-compliant: noreturn function returns
[[noreturn]] int32_t die_bad() {
    if (true) {
        while (true) {}
    }
    return 1;                // Non-compliant — unreachable
}

// Compliant: truly noreturn
[[noreturn]] void die() {
    while (true) {}
}
