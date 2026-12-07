// MISRA C++:2023 — Rule 25.5.3
// Category: Mandatory
//
// static-buffer pointer not reused across calls.

#include <ctime>
#include <cstdint>

// Non-compliant: uses ctime() pointer after subsequent call
void bad() {
    std::time_t t = std::time(nullptr);
    char* p1 = std::ctime(&t);
    (void)p1;
    char* p2 = std::ctime(&t);   // second call invalidates p1
    (void)p2;
    (void)p1;                    // Non-compliant — p1 was invalidated
}
