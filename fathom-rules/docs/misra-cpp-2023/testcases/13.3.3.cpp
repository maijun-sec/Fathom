// MISRA C++:2023 — Rule 13.3.3
// Category: Required
//
// Parameter names shall be unnamed or identical in all declarations.

struct Base {
    virtual void f(int32_t x);
};

struct Bad : Base {
    void f(int32_t y) override;   // Non-compliant — name differs
};

struct Good : Base {
    void f(int32_t x) override;   // Compliant — same name
};

struct GoodUnnamed : Base {
    void f(int32_t) override;     // Compliant — both unnamed
};
