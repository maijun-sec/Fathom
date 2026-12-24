/*
 * Feature matrix for the Clang TAC backend (C).
 *
 * Every function exercises exactly one language construct.  The gate
 * (ClangFeatureCoverageTest) lowers this file and asserts that
 *
 *   1. every function below reaches the TAC program, and
 *   2. no function body contains an "unhandled ..." marker.
 *
 * The marker is how the translator reports a construct it does not
 * understand, so a green gate means "the construct was translated",
 * not "the construct was silently dropped".
 *
 * The file deliberately includes no system header: the include handling
 * is covered by its own case.
 */

/* ---- F01 scalar declarations and initialisers ---- */
int feat_c_scalar_init(void) {
    int a = 1;
    long b = 2L;
    unsigned int c = 3u;
    unsigned char d = 4;
    signed char e = -5;
    short f = 6;
    unsigned long g = 7UL;
    long long h = 8LL;
    float i = 9.5f;
    double j = 10.25;
    _Bool k = 1;
    char l = 'x';
    const int m = 11;
    volatile int n = 12;
    register int o = 13;
    auto int p = 14;
    int q = 15, r = 16, s;
    s = 17;
    return a + (int)b + (int)c + d + e + f + (int)g + (int)h + (int)i
         + (int)j + (int)k + l + m + n + o + p + q + r + s;
}

/* ---- F02 arithmetic, bitwise and comparison operators ---- */
int feat_c_operators(int x, int y) {
    int a = x + y;
    int b = x - y;
    int c = x * y;
    int d = x / y;
    int e = x % y;
    int f = x & y;
    int g = x | y;
    int h = x ^ y;
    int i = x << 1;
    int j = x >> 1;
    int k = ~x;
    int l = -x;
    int m = !x;
    int n = x < y;
    int o = x <= y;
    int p = x > y;
    int q = x >= y;
    int r = x == y;
    int s = x != y;
    int t = x && y;
    int u = x || y;
    return a + b + c + d + e + f + g + h + i + j + k + l + m + n + o + p
         + q + r + s + t + u;
}

/* ---- F03 compound assignment ---- */
int feat_c_compound_assign(int x) {
    int v = x;
    v += 1;
    v -= 2;
    v *= 3;
    v /= 4;
    v %= 5;
    v &= 6;
    v |= 7;
    v ^= 8;
    v <<= 9;
    v >>= 10;
    return v;
}

/* ---- F04 increment and decrement, prefix and postfix ---- */
int feat_c_incdec(int x) {
    int a = x++;
    int b = ++x;
    int c = x--;
    int d = --x;
    return a + b + c + d;
}

/* ---- F05 pointers, dereference and pointer arithmetic ---- */
int feat_c_pointers(int *p, int n) {
    int *q = p;
    int *r = &q[0];
    *q = 1;
    *r = 2;
    q = q + 1;
    q = q - 1;
    q = q + n;
    int **pp = &q;
    **pp = 3;
    return *q + **pp;
}

/* ---- F06 arrays, multi-dimensional arrays, array decay ---- */
int feat_c_arrays(void) {
    int a[4];
    int b[2][3];
    int c[] = {1, 2, 3, 4};
    a[0] = 1;
    a[3] = 4;
    b[1][2] = 5;
    int *p = a;
    int *q = b[0];
    return a[0] + b[1][2] + c[3] + *p + *q + sizeof(a) + sizeof(b);
}

/* ---- F07 designated initialisers and partial initialisation ---- */
struct feat_c_point { int x; int y; int z; };
int feat_c_designated(void) {
    struct feat_c_point a = {1, 2, 3};
    struct feat_c_point b = {.x = 4, .z = 6};
    int arr[5] = {[1] = 10, [3] = 30};
    return a.x + b.x + b.z + arr[1] + arr[3];
}

/* ---- F08 structs, unions, nested structs, pointers to struct ---- */
struct feat_c_inner { int v; };
struct feat_c_outer { struct feat_c_inner in; int w; };
union feat_c_union { int i; float f; };
int feat_c_records(struct feat_c_outer *o) {
    struct feat_c_outer local;
    local.in.v = 1;
    local.w = 2;
    union feat_c_union u;
    u.i = 3;
    o->w = 4;
    return local.in.v + local.w + u.i + o->w;
}

/* ---- F09 bitfields ---- */
struct feat_c_bits { unsigned int a : 3; unsigned int b : 5; int c; };
int feat_c_bitfields(struct feat_c_bits *s) {
    s->a = 1;
    s->b = 2;
    s->c = 3;
    return s->a + s->b + s->c;
}

/* ---- F10 enumerations ---- */
enum feat_c_color { FEAT_C_RED, FEAT_C_GREEN = 5, FEAT_C_BLUE };
int feat_c_enum(enum feat_c_color c) {
    enum feat_c_color local = FEAT_C_BLUE;
    return (int)c + (int)local + FEAT_C_GREEN;
}

/* ---- F11 typedefs ---- */
typedef int feat_c_int_t;
typedef struct feat_c_point feat_c_point_t;
typedef feat_c_int_t *feat_c_intp_t;
int feat_c_typedef(feat_c_point_t p, feat_c_intp_t q) {
    feat_c_int_t a = 1;
    return a + p.x + *q;
}

/* ---- F12 functions: recursion, static, inline, variadic ---- */
static int feat_c_helper(int x) { return x * 2; }
inline int feat_c_inline(int x) { return x + 1; }
int feat_c_recursive(int n) {
    if (n <= 0) {
        return 0;
    }
    return n + feat_c_recursive(n - 1);
}
int feat_c_variadic(int n, ...) { return n; }

/* ---- F13 function pointers, arrays of function pointers ---- */
int feat_c_fnptr_target(int x) { return x + 1; }
int feat_c_fnptr(int x) {
    int (*fp)(int) = feat_c_fnptr_target;
    int (*table[2])(int);
    table[0] = fp;
    table[1] = feat_c_fnptr_target;
    int a = fp(x);
    int b = table[0](x);
    int c = (*fp)(x);
    return a + b + c;
}

/* ---- F14 control flow: if / else if / else ---- */
int feat_c_ifelse(int x) {
    int r = 0;
    if (x > 10) {
        r = 1;
    } else if (x > 5) {
        r = 2;
    } else if (x > 0) {
        r = 3;
    } else {
        r = 4;
    }
    return r;
}

/* ---- F15 control flow: while / do-while / for ---- */
int feat_c_loops(int n) {
    int i = 0;
    int sum = 0;
    while (i < n) {
        sum += i;
        i++;
    }
    do {
        sum--;
    } while (sum > 100);
    for (int k = 0; k < n; k++) {
        if (k == 3) {
            continue;
        }
        if (k == 7) {
            break;
        }
        sum += k;
    }
    for (;;) {
        break;
    }
    return sum;
}

/* ---- F16 switch / case / default / fallthrough ---- */
int feat_c_switch(int x) {
    int r = 0;
    switch (x) {
    case 0:
        r = 1;
        break;
    case 1:
    case 2:
        r = 2;
        break;
    case 3:
        r = 3;
        /* fall through */
    default:
        r += 10;
        break;
    }
    return r;
}

/* ---- F17 goto and labels ---- */
int feat_c_goto(int x) {
    int r = 0;
    if (x < 0) {
        goto done;
    }
    r = 1;
done:
    return r;
}

/* ---- F18 comma and conditional operators ---- */
int feat_c_expr_forms(int x, int y) {
    int a = (x++, y++, x + y);
    int b = x > y ? x : y;
    int c = x > y ? (x > 0 ? 1 : 2) : 3;
    return a + b + c;
}

/* ---- F19 explicit casts ---- */
int feat_c_casts(long l, double d, void *v) {
    int a = (int)l;
    int b = (int)d;
    int c = *(int *)v;
    unsigned int u = (unsigned int)l;
    long back = (long)a;
    return a + b + c + (int)u + (int)back;
}

/* ---- F20 sizeof / alignof / offsetof style ---- */
int feat_c_sizeof(void) {
    struct feat_c_point p;
    return (int)sizeof(int) + (int)sizeof(struct feat_c_point)
         + (int)sizeof(p) + (int)sizeof(feat_c_point);
}

/* ---- F21 string literals, char literals, concatenation ---- */
int feat_c_strings(void) {
    const char *s = "hello" " " "world";
    char c = '\n';
    char q = '\'';
    char z = '\0';
    const char *e = "";
    return (int)s[0] + c + q + z + (int)e[0];
}

/* ---- F22 compound literals ---- */
int feat_c_compound_literal(void) {
    struct feat_c_point p = (struct feat_c_point){1, 2, 3};
    int *a = (int[]){1, 2, 3};
    return p.x + a[1];
}

/* ---- F23 storage classes and linkage ---- */
static int feat_c_static_var = 7;
extern int feat_c_extern_var;
int feat_c_extern_def = 8;
int feat_c_static_storage(void) {
    static int counter = 0;
    counter++;
    return counter + feat_c_static_var + feat_c_extern_def;
}

/* ---- F24 const / volatile qualified pointers ---- */
int feat_c_qualified(int * const cp, const int *pc, volatile int *vp) {
    *cp = 1;
    int a = *pc;
    *vp = a;
    return a;
}

/* ---- F25 nested calls and call chains ---- */
static int feat_c_leaf(int x) { return x; }
static int feat_c_mid(int x) { return feat_c_leaf(x) + 1; }
int feat_c_chain(int x) { return feat_c_mid(feat_c_mid(feat_c_leaf(x))); }

/* ---- F26 assignment expressions as values ---- */
int feat_c_assign_value(int x) {
    int y;
    int z = (y = x + 1);
    return y + z;
}

/* ---- F27 multi-level pointer types ---- */
int feat_c_ptr_ptr(void) {
    int v = 1;
    int *p = &v;
    int **pp = &p;
    int ***ppp = &pp;
    ***ppp = 2;
    return ***ppp;
}

/* ---- F28 struct returned by value and passed by value ---- */
struct feat_c_pair { int a; int b; };
struct feat_c_pair feat_c_make(int x) {
    struct feat_c_pair p;
    p.a = x;
    p.b = x + 1;
    return p;
}
int feat_c_use_pair(int x) {
    struct feat_c_pair p = feat_c_make(x);
    return p.a + p.b;
}
