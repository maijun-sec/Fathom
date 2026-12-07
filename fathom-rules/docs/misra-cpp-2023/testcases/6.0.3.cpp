// MISRA C++:2023 — Rule 6.0.3
// Category: Advisory
//
// Global namespace should only contain main / namespace / extern "C".

#include <cstdint>

// Non-compliant: free function in global namespace
int32_t helper() {         // Non-compliant
    return 42;
}

namespace app {
    int32_t f() {           // Compliant — in named namespace
        return 1;
    }
}

// Compliant: extern "C" block
extern "C" {
    int32_t c_api() {      // Compliant
        return 0;
    }
}

int32_t main() {           // Compliant
    return 0;
}
