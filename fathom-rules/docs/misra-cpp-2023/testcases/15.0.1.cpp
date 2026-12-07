// MISRA C++:2023 — Rule 15.0.1
// Category: Required
//
// Special member functions shall be provided appropriately.

#include <cstdint>
#include <cstddef>

// Non-compliant: has pointer, no ctor/dtor
struct Bad {
    int32_t* p;
    int32_t size = 0;
};

// Compliant: rule-of-3
struct Good {
    int32_t* p;
    int32_t size;
    Good() : p(nullptr), size(0) {}
    ~Good() { delete[] p; }
    Good(const Good& other);
    Good& operator=(const Good& other);
};

Good::Good(const Good& o) : p(new int32_t[o.size]), size(o.size) {}
Good& Good::operator=(const Good& o) {
    if (this != &o) {
        delete[] p;
        size = o.size;
        p = new int32_t[size];
    }
    return *this;
}
