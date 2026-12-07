// MISRA C++:2023 — Rule 0.2.4
// Category: Advisory
// Analysis: Decidable, System
//
// Functions with limited visibility should be used at least once.

#include <cstdint>

namespace {
    // Non-compliant: helper never called from this TU
    int32_t dead_helper() {
        return 42;
    }
}

// Compliant: static helper used
namespace {
    int32_t live_helper() {
        return 1;
    }
}

int32_t use_helper() {
    return live_helper();
}

// Compliant: internal-linkage function used
static int32_t scoped_fn() {
    return 0;
}

int32_t caller() {
    return scoped_fn();
}
