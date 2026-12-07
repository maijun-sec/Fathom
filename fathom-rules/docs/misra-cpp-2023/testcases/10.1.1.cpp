// MISRA C++:2023 — Rule 10.1.1
// Category: Advisory
//
// Pointer/ref parameter should be const where appropriate.

#include <cstdint>

// Non-compliant: pointer param without const
void print_buf(int32_t* buf, int32_t len);   // Non-compliant

// Compliant
void print_buf_const(const int32_t* buf, int32_t len);

// Non-compliant: ref param without const
int32_t& get_mut(int32_t& x);                // Non-compliant

// Compliant
const int32_t& get_ro(const int32_t& x);
