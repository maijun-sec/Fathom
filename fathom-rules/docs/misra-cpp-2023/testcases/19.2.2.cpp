// MISRA C++:2023 — Rule 19.2.2
// Category: Required
//
// #include shall use <...> or "...".

#include <cstdint>                  // Compliant
#include "my_header.h"             // Compliant

// Non-compliant: token paste in include name (rare but illustrative)
// #include MY_HEADER              // Non-compliant

int32_t main() { return 0; }
