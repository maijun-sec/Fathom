// MISRA C++:2023 — Rule 13.1.2
// Category: Required
//
// Base class shall not be both virtual and non-virtual in the same hierarchy.

struct Base {};

struct A : virtual Base {};
struct B : Base {};              // Non-compliant — mixed virtual/non-virtual

// Compliant
struct A2 : virtual Base {};
struct B2 : virtual Base {};     // Compliant
