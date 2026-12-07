// MISRA C++:2023 — Directive 5.7.2
// Category: Advisory
//
// Sections of code should not be "commented out".

#include <cstdint>

// Non-compliant: code commented out
// int32_t dead_code() {
//     return 42;
// }

// Non-compliant: large block commented out
/*
int32_t also_dead(int32_t x) {
    if (x > 0) {
        return x;
    }
    return -x;
}
*/

// Compliant: no commented-out code
int32_t live_code(int32_t x) {
    return x * 2;
}
