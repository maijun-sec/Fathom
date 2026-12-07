// MISRA C++:2023 — Rule 6.4.1
// Category: Required
//
// Inner scope shall not hide outer scope variable.

#include <cstdint>

int32_t count = 0;         // outer scope (file)

void f() {
    int32_t local = 1;     // Compliant — different name from outer

    if (local > 0) {
        int32_t count = 2; // Non-compliant — hides outer 'count'
        (void)count;
    }
}

// Compliant: different name in inner scope
void g() {
    int32_t total = 0;
    if (total > 0) {
        int32_t diff = 1;  // Compliant — different name
        (void)diff;
    }
}
