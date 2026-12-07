// MISRA C++:2023 — Rule 21.6.5
// Category: Required
//
// Incomplete class type shall not be deleted.

class Incomplete;             // forward decl

void bad(Incomplete* p) {
    delete p;                 // Non-compliant — type is incomplete here
}

class Incomplete {};
