// MISRA C++:2023 — Rule 18.3.3
// Category: Required
//
// ctor/dtor function-try handler shall not access non-static members.

#include <cstdint>

struct Bad {
    int32_t v;
    Bad() try : v(1) {
        // ...
    } catch (...) {
        v = 0;                                    // Non-compliant — member access
    }
};

struct Good {
    int32_t v;
    Good() try : v(1) {
    } catch (...) {
        int32_t local = 0;                        // Compliant — local
        (void)local;
    }
};
