// MISRA C++:2023 — Rule 28.6.2
// Category: Required
//
// Forwarding references and std::forward used together.

#include <utility>
#include <string>

// Non-compliant: T&& used without std::forward
template <typename T>
void bad(T&& t) {
    g(t);                      // Non-compliant — should forward
}

// Non-compliant: std::forward on non-forwarding ref
template <typename T>
void wrong(T& t) {
    g(std::forward<T>(t));     // Non-compliant — T& is not forwarding ref
}

// Compliant
template <typename T>
void good(T&& t) {
    g(std::forward<T>(t));
}

extern void g(std::string&);
extern void g(std::string&&);
