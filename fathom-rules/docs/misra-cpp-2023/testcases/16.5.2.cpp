// MISRA C++:2023 — Rule 16.5.2
// Category: Required
//
// operator& shall not be overloaded.

struct Bad {
    int32_t v = 0;
    // Non-compliant
    Bad* operator&() {                            // Non-compliant
        return this;
    }
};

struct Good {
    int32_t v = 0;
};
