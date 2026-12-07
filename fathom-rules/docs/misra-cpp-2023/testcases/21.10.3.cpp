// MISRA C++:2023 — Rule 21.10.3
// Category: Required
//
// <csignal> shall not be used.

#include <csignal>
#include <cstdint>

// Non-compliant
void handler(int32_t) {}

void bad() {
    signal(SIGINT, handler);   // Non-compliant
}
