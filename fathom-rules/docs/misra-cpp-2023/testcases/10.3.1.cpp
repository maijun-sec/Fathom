// MISRA C++:2023 — Rule 10.3.1
// Category: Advisory
//
// No unnamed namespaces in header files.

#include <cstdint>

// Non-compliant: unnamed namespace in header
namespace {                    // Non-compliant
    int32_t header_helper() { return 1; }
}

// Compliant: named namespace in header
namespace app {
    int32_t header_helper_ok() { return 1; }
}
