// MISRA C++:2023 — Rule 7.11.2
// Category: Required
//
// Array argument shall not decay to pointer.

#include <cstdint>
#include <cstddef>

// Non-compliant: takes pointer instead of array reference/size
void process_buf(int32_t* buf);  // Non-compliant design

void f(int32_t arr[16]) {
    process_buf(arr);              // Non-compliant — array decays
}

// Compliant: pass by reference + size
void process_buf_safe(int32_t (&buf)[16]);

void g(int32_t arr[16]) {
    process_buf_safe(arr);         // Compliant
}
