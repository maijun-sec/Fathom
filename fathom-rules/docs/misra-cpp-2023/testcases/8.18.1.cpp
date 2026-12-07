// MISRA C++:2023 — Rule 8.18.1
// Category: Mandatory
//
// Object not copied to overlapping object.

#include <cstdint>
#include <cstring>

// Non-compliant: memcpy with overlapping buffers
void bad_overlap(int32_t* buf, int32_t n) {
    std::memcpy(buf, buf + 1, (n - 1) * sizeof(int32_t));  // Non-compliant
}

// Compliant: memmove
void good_overlap(int32_t* buf, int32_t n) {
    std::memmove(buf, buf + 1, (n - 1) * sizeof(int32_t));  // Compliant
}
