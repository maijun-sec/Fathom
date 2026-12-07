// MISRA C++:2023 — Rule 0.0.2
// Category: Advisory
// Analysis: Undecidable, System
//
// Controlling expressions should not be invariant.

#include <cstdint>

constexpr int32_t LIMIT = 100;

// Non-compliant: condition always true (constexpr)
int32_t clamp(int32_t x) {
    if (LIMIT > 0) {       // Non-compliant — invariant
        return x;
    }
    return -x;
}

// Non-compliant: while(true) idiom is allowed only when loop has break
// (Advisory — most tools flag it)
void spin() {
    while (true) {         // Non-compliant if no break
        // do nothing forever
    }
}

// Compliant: loop with break
void countdown(int32_t n) {
    while (true) {
        if (n <= 0) break;
        --n;
    }
}

// Compliant: non-constant condition
int32_t step(int32_t n) {
    if (n > 0) {
        return n;
    }
    return 0;
}
