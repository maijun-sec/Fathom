// MISRA C++:2023 — Rule 6.9.1
// Category: Required
//
// Same type alias in all declarations of the same entity.

#include <cstdint>

// Compliant: consistent use of stdint.h type
extern int32_t counter;
// elsewhere: extern int32_t counter;  // Compliant

// Non-compliant: typedef renamed inconsistently
typedef int32_t MyInt32;

extern MyInt32 value;
// elsewhere using std::int32_t:
extern std::int32_t value;   // Non-compliant — different alias for same type

// Compliant: pick one alias and stick to it
using Id = int32_t;
extern Id x;
extern int32_t x;            // Non-compliant — different alias
