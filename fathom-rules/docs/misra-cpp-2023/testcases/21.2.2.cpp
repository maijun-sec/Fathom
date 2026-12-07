// MISRA C++:2023 — Rule 21.2.2
// Category: Required
//
// C string handling functions shall not be used.

#include <cstring>
#include <cstdint>
#include <string>

// Non-compliant
int32_t bad(const char* a, const char* b) {
    return strcmp(a, b);      // Non-compliant
}

// Compliant: std::string
int32_t good(const std::string& a, const std::string& b) {
    return a.compare(b);
}
