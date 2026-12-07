// MISRA C++:2023 — Rule 5.7.1
// Category: Required
//
// The character sequence /* shall not be used within a C-style comment.

#include <cstdint>

/*
 * Outer comment /* nested Non-compliant — nested C-style comment
 */
extern int32_t bad;

/* Compliant: no nesting */
extern int32_t good;

// Compliant: line comment
extern int32_t also_good;
