// MISRA C++:2023 — Rule 19.2.1
// Category: Required
//
// Header shall have include guard.

#include <cstdint>

// Non-compliant: missing guard
// (this is .cpp; the rule applies to .h / .hpp)

// Compliant: typical guard pattern
#ifndef HEADER_GUARD_TEST_H
#define HEADER_GUARD_TEST_H
constexpr int32_t guard_value = 1;
#endif
