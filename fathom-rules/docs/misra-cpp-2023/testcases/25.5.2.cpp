// MISRA C++:2023 — Rule 25.5.2
// Category: Mandatory
//
// localeconv/getenv/setlocale/strerror pointers used as const.

#include <cstdlib>
#include <cstdint>

void bad() {
    char* p = getenv("PATH");  // Non-compliant — pointer not const
    (void)p;
}

void good() {
    const char* p = getenv("PATH");  // Compliant
    (void)p;
}
