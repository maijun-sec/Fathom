// MISRA C++:2023 — Directive 15.8.1
// Category: Required
//
// Copy/move assignment shall handle self-assignment.

#include <cstdint>

struct Bad {
    int32_t* p;
    int32_t size;

    Bad& operator=(const Bad& other) {  // Non-compliant — no self-check
        delete[] p;
        size = other.size;
        p = new int32_t[size];
        for (int32_t i = 0; i < size; ++i) p[i] = other.p[i];
        return *this;
    }
};

struct Good {
    int32_t* p = nullptr;
    int32_t size = 0;

    Good& operator=(const Good& other) {  // Compliant
        if (this != &other) {             // self-check
            int32_t* np = new int32_t[other.size];
            for (int32_t i = 0; i < other.size; ++i) np[i] = other.p[i];
            delete[] p;
            p = np;
            size = other.size;
        }
        return *this;
    }
};
