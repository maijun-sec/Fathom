// MISRA C++:2023 — Rule 13.1.1
// Category: Advisory
//
// Classes should not be inherited virtually.

struct Base {};

struct Bad : virtual Base {};   // Non-compliant

struct Good : Base {};           // Compliant
