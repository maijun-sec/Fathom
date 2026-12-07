// MISRA C++:2023 — Rule 8.2.11
// Category: Required
//
// Ellipsis argument type shall be appropriate.

#include <cstdint>
#include <cstdarg>

extern void vaf(int32_t n, ...);

// Non-compliant: passing class type to ellipsis
struct S { int32_t x; };

void f(S s) {
    vaf(1, s);               // Non-compliant — class type to ...
}

// Compliant: pass trivially-copyable POD
void g(int32_t x, double d) {
    vaf(2, x, d);            // Compliant — POD
}
