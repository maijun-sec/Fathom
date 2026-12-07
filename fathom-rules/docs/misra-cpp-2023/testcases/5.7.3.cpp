// MISRA C++:2023 — Rule 5.7.3
// Category: Required
//
// Line-splicing shall not be used in // comments.

#include <cstdint>

// Non-compliant: line-splicing in // comment \
extern int32_t bad;

// Compliant: regular comment
extern int32_t good;
