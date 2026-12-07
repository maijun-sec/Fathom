// MISRA C++:2023 — Rule 19.3.3
// Category: Required
//
// Mixed-use macro parameter shall not be further expanded.

#include <cstdint>

// Non-compliant: param used both with # and without
#define MIXED(x) (#x) x            // Non-compliant

// Compliant: separate macros
#define STRINGIFY(x) #x
#define PASTE(x) x
