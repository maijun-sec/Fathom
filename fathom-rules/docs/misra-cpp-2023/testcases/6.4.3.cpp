// MISRA C++:2023 — Rule 6.4.3
// Category: Required
//
// Dependent base names shall be resolved by qualified lookup.

#include <cstdint>

template <typename T>
struct Base {
    void name() {}
};

template <typename T>
struct Derived : Base<T> {
    // Non-compliant: unqualified 'name' from dependent base
    void call() {
        name();            // Non-compliant — should be this->name()
    }
};

// Compliant: qualified
template <typename T>
struct Good : Base<T> {
    void call() {
        this->name();      // Compliant
    }
};
