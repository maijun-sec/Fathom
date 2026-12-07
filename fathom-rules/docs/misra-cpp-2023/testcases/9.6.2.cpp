// MISRA C++:2023 — Rule 9.6.2
// Category: Required
//
// goto shall reference label in a surrounding block.

#include <cstdint>

void outer() {
    {
        // Non-compliant: label is in another block
        int32_t x = 1;
        (void)x;
        if (true) goto later;  // Non-compliant — target is in another block
    }
    later:
    return;
}
