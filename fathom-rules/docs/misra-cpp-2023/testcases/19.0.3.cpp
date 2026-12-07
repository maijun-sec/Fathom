// MISRA C++:2023 — Rule 19.0.3
// Category: Advisory
//
// #include should only be preceded by preprocessor directives or comments.

#include <cstdint>             // Compliant — first token

constexpr int32_t k = 1;
#include <cstring>             // Non-compliant — preceded by code

int32_t main() {
    return k;
}
