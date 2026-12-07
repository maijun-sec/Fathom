// MISRA C++:2023 — Rule 6.5.1
// Category: Advisory
//
// External linkage function/object should be declared in a header file.

#include <cstdint>

// Non-compliant: function with external linkage defined in .cpp without header
int32_t external_helper() {  // Non-compliant — should be in header
    return 1;
}

// Compliant: namespace-scoped
namespace internal {
    int32_t helper() {       // Compliant
        return 2;
    }
}
