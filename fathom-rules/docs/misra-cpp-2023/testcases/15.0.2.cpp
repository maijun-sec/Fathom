// MISRA C++:2023 — Rule 15.0.2
// Category: Advisory
//
// Copy/move member functions shall have appropriate signatures.

struct S {
    int32_t v = 0;

    // Non-compliant (Advisory): missing const ref
    S& operator=(S other) {       // Non-compliant
        v = other.v;
        return *this;
    }
};

// Compliant
struct Good {
    int32_t v = 0;
    Good& operator=(const Good& other) & {  // Compliant
        if (this != &other) {
            v = other.v;
        }
        return *this;
    }
};
