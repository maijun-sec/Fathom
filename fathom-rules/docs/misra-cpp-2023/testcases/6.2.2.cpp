// MISRA C++:2023 — Rule 6.2.2
// Category: Required
//
// All declarations of variable/function shall have same type.

#include <cstdint>

// Non-compliant: type mismatch between declaration and definition
extern int32_t value;
// elsewhere
extern int64_t value;      // Non-compliant — different type

// Compliant: consistent declarations
extern int32_t count;
extern int32_t count;      // Compliant
