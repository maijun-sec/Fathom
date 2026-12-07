// MISRA C++:2023 — Rule 21.2.1
// Category: Required
//
// atof/atoi/atol/atoll shall not be used.

#include <cstdlib>
#include <cstdint>
#include <string>

// Non-compliant
int32_t bad1(const char* s) {
    return atoi(s);           // Non-compliant
}

double bad2(const char* s) {
    return atof(s);           // Non-compliant
}

// Compliant
int32_t good1(const std::string& s) {
    return std::stoi(s);
}
