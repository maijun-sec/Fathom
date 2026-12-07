// MISRA C++:2023 — Rule 14.1.1
// Category: Advisory
//
// Data members all public or all private.

#include <cstdint>

// Non-compliant: mixed
struct Mixed {
public:
    int32_t a = 1;
private:
    int32_t b = 2;            // Non-compliant
};

// Compliant
struct AllPublic {
    int32_t a = 1;
    int32_t b = 2;
};

struct AllPrivate {
private:
    int32_t a = 1;
    int32_t b = 2;
};
