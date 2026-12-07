// MISRA C++:2023 — Rule 21.10.2
// Category: Required
//
// <csetjmp> shall not be used.

#include <csetjmp>
#include <cstdint>

// Non-compliant
jmp_buf env;

void bad() {
    if (setjmp(env)) {
        return;
    }
    longjmp(env, 1);
}
