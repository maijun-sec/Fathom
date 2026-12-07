// MISRA C++:2023 — Rule 6.5.2
// Category: Advisory
//
// Internal linkage should be specified appropriately.

#include <cstdint>

namespace {
    // Compliant: in anonymous namespace (internal linkage)
    int32_t anon_helper() {
        return 1;
    }
}

// Non-compliant: free function in named namespace without static
namespace app {
    int32_t exposed() {      // Non-compliant — should be static or anonymous ns
        return 2;
    }
}

// Compliant: static
static int32_t file_local_helper() {
    return 3;
}
