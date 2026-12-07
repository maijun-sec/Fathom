// MISRA C++:2023 — Rule 19.2.3
// Category: Required
//
// Header file name shall not contain ', ", \, /*, //.

#include <cstdint>                  // Compliant

// Non-compliant: trailing comment in include (will break)
// #include <foo"bar>             // Non-compliant
