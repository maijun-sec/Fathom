// MISRA C++:2023 — Rule 13.3.2
// Category: Required
//
// Default argument shall not differ between override and base.

struct Base {
    virtual void f(int32_t x = 1);
};

struct Bad : Base {
    void f(int32_t x = 2) override;   // Non-compliant — default arg differs
};

struct Good : Base {
    void f(int32_t x = 1) override;   // Compliant — same default
};
