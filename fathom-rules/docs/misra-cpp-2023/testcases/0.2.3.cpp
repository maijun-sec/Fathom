// MISRA C++:2023 — Rule 0.2.3
// Category: Advisory
// Analysis: Decidable, Single Translation Unit
//
// Types with limited visibility should be used at least once.

#include <cstdint>

namespace {
    // Non-compliant: type alias declared but never used
    using UnusedAlias = int32_t;
}

// Compliant: type alias used
namespace {
    using Counter = int32_t;
}

void f() {
    Counter c = 0;
    ++c;
    (void)c;
}

// Compliant: alias used in function signature
namespace {
    using Callback = void(*)(int32_t);
}

extern void register_cb(Callback);
