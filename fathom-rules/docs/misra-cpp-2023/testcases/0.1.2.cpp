// MISRA C++:2023 — Rule 0.1.2
// Category: Required
// Analysis: Decidable, Single Translation Unit
//
// The value returned by a function shall be used.

#include <cstdio>
#include <cstdlib>
#include <cstring>

extern int32_t compute_value();

// Non-compliant: return value discarded
void bad1() {
    compute_value();        // Non-compliant
}

// Non-compliant: scanf return value not checked
void bad2(const char* buf) {
    int32_t x;
    std::sscanf(buf, "%d", &x);   // Non-compliant — return not checked
}

// Compliant: assignment captures return
void good1() {
    int32_t v = compute_value();
    (void)v;
}

// Compliant: explicit cast to void documents intentional discard
void good2(const char* buf) {
    int32_t x;
    (void)std::sscanf(buf, "%d", &x);  // Compliant
}

// Compliant: use return in expression
void good3(int32_t* out) {
    *out = compute_value();
}
