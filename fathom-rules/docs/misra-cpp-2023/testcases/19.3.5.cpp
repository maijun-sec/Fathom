// MISRA C++:2023 — Rule 19.3.5
// Category: Required
//
// Directive-like tokens shall not appear in macro args.

#include <cstdint>

// Non-compliant: '#include' literal in arg
#define BAD_INCLUDE(x) #x          // would not actually expand #include

// Compliant
#define STRINGIFY(x) #x
