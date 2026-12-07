// A C++ sample that exercises the subset the Clang backend supports:
// a namespace, a struct with a constructor and a method, a class with
// methods, a function template and a closure.
namespace ns {
    int helper(int x) { return x + 1; }
}

struct Point {
    int x;
    int y;
    int sum() const { return x + y; }
    Point(int a, int b) : x(a), y(b) {}
};

class Box {
public:
    void set(int v) { value = v; }
    int get() { return value; }
private:
    int value;
};

template <typename T>
T twice(T v) { return v + v; }

int use(int n) {
    Point p(n, n + 1);
    Box b;
    b.set(n);
    int total = p.sum() + b.get() + ns::helper(n);
    auto lam = [&](int k) { return k + total; };
    return lam(1) + twice(n);
}
