/*
 * Feature matrix for the Clang TAC backend (C++).
 *
 * Same contract as features_c.c: one construct per function, and the
 * gate asserts that each function reaches the TAC program without an
 * "unhandled ..." marker.
 */

/* ---- F30 class with data members, methods, access control ---- */
class feat_cpp_point {
public:
    int x;
    int y;
    feat_cpp_point(int a, int b) : x(a), y(b) {}
    int sum() const { return x + y; }
    void set(int a) { x = a; }
    ~feat_cpp_point() {}
private:
    int hidden;
};

/* ---- F31 inheritance and virtual dispatch ---- */
class feat_cpp_base {
public:
    virtual int value() { return 1; }
    virtual ~feat_cpp_base() {}
};
class feat_cpp_derived : public feat_cpp_base {
public:
    int value() override { return 2; }
};

/* ---- F32 namespaces and qualified names ---- */
namespace feat_cpp_ns {
int helper(int x) { return x + 1; }
struct box { int v; };
}

/* ---- F33 references and default arguments ---- */
void feat_cpp_byref(int &out, int in) { out = in; }
int feat_cpp_default(int a, int b = 2) { return a + b; }

/* ---- F34 operator overloading ---- */
struct feat_cpp_vec {
    int x;
    int y;
    feat_cpp_vec operator+(const feat_cpp_vec &o) const {
        feat_cpp_vec r;
        r.x = x + o.x;
        r.y = y + o.y;
        return r;
    }
    feat_cpp_vec &operator+=(const feat_cpp_vec &o) {
        x += o.x;
        y += o.y;
        return *this;
    }
    bool operator==(const feat_cpp_vec &o) const { return x == o.x && y == o.y; }
};

/* ---- F35 function templates and class templates ---- */
template <typename T> T feat_cpp_tmpl_add(T a, T b) { return a + b; }
template <typename T> struct feat_cpp_tmpl_box {
    T value;
    T get() const { return value; }
};

/* ---- F36 lambdas and captures ---- */
int feat_cpp_lambda(int n) {
    int captured = n * 2;
    int result = 0;
    int add = [&](int v) { result = v + captured; };
    add(1);
    auto mul = [captured](int v) { return v * captured; };
    result += mul(2);
    return result;
}

/* ---- F37 new / delete ---- */
int feat_cpp_new_delete(void) {
    int *p = new int(5);
    int v = *p;
    delete p;
    int *a = new int[4];
    a[0] = 1;
    delete[] a;
    return v;
}

/* ---- F38 range-based for ---- */
int feat_cpp_range_for(void) {
    int sum = 0;
    int data[4] = {1, 2, 3, 4};
    for (int v : data) {
        sum += v;
    }
    return sum;
}

/* ---- F39 auto, nullptr, and using aliases ---- */
using feat_cpp_int = int;
int feat_cpp_auto(int x) {
    auto y = x + 1;
    int *p = nullptr;
    feat_cpp_int z = 3;
    return y + z + (p == nullptr ? 0 : 1);
}

/* ---- F40 exceptions ---- */
int feat_cpp_exception(int x) {
    try {
        if (x > 0) {
            throw x;
        }
        return 1;
    } catch (int e) {
        return e;
    }
}

/* ---- F41 static members, const members, mutable members ---- */
class feat_cpp_counter {
public:
    static int total;
    const int fixed;
    mutable int cached;
    feat_cpp_counter() : fixed(1), cached(0) {}
    void bump() { cached++; total++; }
};
int feat_cpp_counter::total = 0;

/* ---- F42 nested classes and friend declarations ---- */
class feat_cpp_outer {
    class feat_cpp_inner {
    public:
        int v;
    };
public:
    int make() {
        feat_cpp_inner i;
        i.v = 1;
        return i.v;
    }
    friend int feat_cpp_friend(feat_cpp_outer &o);
};
int feat_cpp_friend(feat_cpp_outer &o) { return o.make(); }

/* ---- F43 the four C++ casts ---- */
class feat_cpp_polymorphic {
public:
    virtual ~feat_cpp_polymorphic() {}
    virtual int id() { return 1; }
};
int feat_cpp_casts(double d, void *v, feat_cpp_polymorphic *p) {
    int a = static_cast<int>(d);
    int b = reinterpret_cast<int>(v);
    const int *cp = &a;
    int *q = const_cast<int *>(cp);
    feat_cpp_polymorphic *r = dynamic_cast<feat_cpp_polymorphic *>(p);
    return a + b + *q + (r == nullptr ? 0 : r->id());
}

/* ---- F44 copy construction and assignment ---- */
class feat_cpp_copyable {
public:
    int v;
    feat_cpp_copyable(int a) : v(a) {}
    feat_cpp_copyable(const feat_cpp_copyable &o) : v(o.v) {}
    feat_cpp_copyable &operator=(const feat_cpp_copyable &o) {
        v = o.v;
        return *this;
    }
};

/* ---- F45 static_assert and constexpr ---- */
static_assert(sizeof(int) == 4, "int must be four bytes");
constexpr int feat_cpp_constexpr_fn(int x) { return x * 2; }

/* ---- F46 enum classes ---- */
enum class feat_cpp_color { red, green };
int feat_cpp_enum_class(feat_cpp_color c) {
    feat_cpp_color local = feat_cpp_color::red;
    return (int)c + (int)local;
}

/* ---- F47 member initialisation lists and delegating constructors ---- */
class feat_cpp_delegating {
public:
    int a;
    int b;
    feat_cpp_delegating() : a(0), b(0) {}
    feat_cpp_delegating(int x) : feat_cpp_delegating() { a = x; }
};

/* ---- F48 template member functions ---- */
class feat_cpp_tmpl_member {
public:
    template <typename T> T id(T v) { return v; }
};

/* ---- F49 variadic templates ---- */
template <typename... Args> int feat_cpp_variadic(Args... args) {
    return sizeof...(args);
}

/* ---- F50 decltype and type traits ---- */
int feat_cpp_decltype(int x) {
    decltype(x) y = x + 1;
    return y;
}

/* ---- F51 trailing return type ---- */
auto feat_cpp_trailing(int x) -> int { return x + 1; }

/* ---- F52 braced initialisation lists ---- */
struct feat_cpp_agg { int a; int b; };
int feat_cpp_braced(void) {
    feat_cpp_agg g = {1, 2};
    int arr[3] = {1, 2, 3};
    return g.a + g.b + arr[2];
}

/* ---- F53 this pointer and member access chains ---- */
class feat_cpp_chain {
public:
    int v;
    feat_cpp_chain *self() { return this; }
};
int feat_cpp_this(void) {
    feat_cpp_chain c;
    c.v = 1;
    return c.self()->v;
}

/* ---- F54 overloading and name hiding ---- */
int feat_cpp_overload(int x) { return x; }
double feat_cpp_overload(double x) { return x; }

/* ---- F55 multiple inheritance ---- */
class feat_cpp_mi1 { public: int a() { return 1; } };
class feat_cpp_mi2 { public: int b() { return 2; } };
class feat_cpp_mi3 : public feat_cpp_mi1, public feat_cpp_mi2 {
public:
    int both() { return a() + b(); }
};
