// MISRA C++:2023 — Rule 28.6.1
// Category: Required
//
// std::move arg shall be non-const lvalue.

#include <utility>
#include <cstdint>
#include <string>

// Non-compliant: const lvalue
void bad(const std::string s) {
    std::string t = std::move(s);  // Non-compliant — const lvalue
    (void)t;
}

// Non-compliant: rvalue passed
void ok(std::string&& s) {
    std::string t = std::move(s);  // Non-compliant — rvalue, use forward
    (void)t;
}

// Compliant: non-const lvalue
void good(std::string s) {
    std::string t = std::move(s);
    (void)t;
}
