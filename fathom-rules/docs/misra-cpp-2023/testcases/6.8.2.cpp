// MISRA C++:2023 — Rule 6.8.2
// Category: Mandatory
//
// Function shall not return reference/pointer to local variable.

#include <cstdint>

// Non-compliant: returning reference to local
int32_t& bad_ref() {
    int32_t x = 42;
    return x;               // Non-compliant — x destroyed at return
}

// Non-compliant: returning pointer to local
const int32_t* bad_ptr() {
    int32_t y = 1;
    return &y;              // Non-compliant
}

// Compliant: static lifetime
static int32_t persistent = 0;
int32_t& good_ref() {
    return persistent;      // Compliant
}

// Compliant: input parameter
int32_t& good_ref_inout(int32_t& in) {
    return in;              // Compliant
}
