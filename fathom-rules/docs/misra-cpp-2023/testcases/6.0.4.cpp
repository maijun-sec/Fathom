// MISRA C++:2023 — Rule 6.0.4
// Category: Required
//
// 'main' shall not be used other than the global function main.

#include <cstdint>

namespace bad {
    // Non-compliant: 'main' as non-global function
    int32_t main() {       // Non-compliant
        return 0;
    }
}

// Compliant: global main
int32_t main() {
    return 0;
}
