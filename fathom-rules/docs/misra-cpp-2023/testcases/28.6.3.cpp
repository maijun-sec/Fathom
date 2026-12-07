// MISRA C++:2023 — Rule 28.6.3
// Category: Required
//
// Object shall not be used while in potentially moved-from state.

#include <utility>
#include <cstdint>
#include <string>

// Non-compliant: use of s after std::move(s)
int32_t bad() {
    std::string s = "hello";
    std::string other = std::move(s);   // moves from s
    (void)s;                             // Non-compliant — s may be moved-from
    return static_cast<int32_t>(other.length() > 0);
}

// Compliant
int32_t good() {
    std::string s = "hello";
    std::string other = s;               // copy, not move
    int32_t n = static_cast<int32_t>(other.length() > 0);
    (void)s;                             // Compliant — s is intact
    return n;
}
