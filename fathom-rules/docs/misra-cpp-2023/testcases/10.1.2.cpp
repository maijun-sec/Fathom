// MISRA C++:2023 — Rule 10.1.2
// Category: Required
//
// volatile shall be used appropriately.

#include <cstdint>

// Non-compliant: volatile on plain local
void bad() {
    volatile int32_t v = 1;   // Non-compliant — not a register/memory-mapped
    (void)v;
}

// Compliant: hardware register simulation
extern volatile uint32_t HW_REG_STATUS;
void good() {
    uint32_t s = HW_REG_STATUS;
    (void)s;
}
