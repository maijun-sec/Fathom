#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Copyright (c) 2026 maijun
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

"""Generate the R618 C/C++ syntax feature corpus.

Every entry becomes one self-contained translation unit under
``fathom-clang/src/test/resources/io/github/maijunsec/fathom/clang/features2/`` plus one
row in ``manifest.tsv``.

Why one file per feature
------------------------
A feature that the frontend cannot parse usually breaks the *whole*
translation unit, not just its own function.  Keeping one feature per
file means the measurement matrix can attribute a parse failure to
exactly one construct instead of to a whole standard level.

Manifest columns
----------------
``id``      stable feature id, e.g. ``C99.VLA``
``std``     the standard level the feature belongs to
``lang``    ``c`` or ``c++``
``file``    the corpus file, relative to ``features2/``
``symbols`` comma-separated list of the ``feat_*`` symbols the file defines
``expect``  ``full``  - the symbol must reach the TAC with a non-empty body
            ``weak``  - the symbol must reach the TAC, the body may be trivial
            ``parse`` - the file must parse cleanly; no symbol is required

Regenerate with::

    python fathom-clang/scripts/gen_feature_corpus.py
"""

import io
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.abspath(os.path.join(HERE, '..', 'src', 'test', 'resources',
                                   'io', 'github', 'maijunsec', 'fathom', 'clang', 'features2'))

# --------------------------------------------------------------------------
# C features
# --------------------------------------------------------------------------

C = [
    # ---- C90 ------------------------------------------------------------
    ("C90.SCALARS", "c90", "c", "full", """
int feat_c90_scalars(void) {
    char a = 1;
    signed char b = 2;
    unsigned char c = 3;
    short d = 4;
    unsigned short e = 5;
    int f = 6;
    unsigned int g = 7;
    long h = 8;
    unsigned long i = 9;
    float j = 1.0f;
    double k = 2.0;
    long double l = 3.0L;
    return a + b + c + d + e + f + g + h + i + (int)j + (int)k + (int)l;
}
"""),
    ("C90.VOID", "c90", "c", "full", """
void feat_c90_void_return(void) {
    int x = 1;
    (void)x;
    return;
}
"""),
    ("C90.POINTERS", "c90", "c", "full", """
int feat_c90_pointers(void) {
    int value = 7;
    int *p = &value;
    int **pp = &p;
    return **pp;
}
"""),
    ("C90.ARRAYS", "c90", "c", "full", """
int feat_c90_arrays(void) {
    int one[4];
    int two[2][3];
    one[0] = 1;
    two[1][2] = 5;
    return one[0] + two[1][2];
}
"""),
    ("C90.FUNCTIONS", "c90", "c", "full", """
static int feat_c90_functions_helper(int n) {
    return n * 2;
}
int feat_c90_functions(int n) {
    int (*fp)(int) = feat_c90_functions_helper;
    return fp(n) + feat_c90_functions_helper(n + 1);
}
"""),
    ("C90.STRUCT", "c90", "c", "full", """
struct feat_c90_struct { int a; char b; };
int feat_c90_struct(void) {
    struct feat_c90_struct s;
    s.a = 1;
    s.b = 'x';
    return s.a + s.b;
}
"""),
    ("C90.UNION", "c90", "c", "full", """
union feat_c90_union { int i; char c[4]; };
int feat_c90_union(void) {
    union feat_c90_union u;
    u.i = 0;
    u.c[0] = 1;
    return u.i;
}
"""),
    ("C90.ENUM", "c90", "c", "full", """
enum feat_c90_enum { FEAT_C90_A, FEAT_C90_B = 5, FEAT_C90_C };
int feat_c90_enum(void) {
    enum feat_c90_enum e = FEAT_C90_B;
    return (int)e + FEAT_C90_C;
}
"""),
    ("C90.TYPEDEF", "c90", "c", "full", """
typedef int feat_c90_typedef_int;
typedef struct { int v; } feat_c90_typedef_struct;
int feat_c90_typedef(void) {
    feat_c90_typedef_int a = 1;
    feat_c90_typedef_struct s;
    s.v = 2;
    return a + s.v;
}
"""),
    ("C90.STORAGE", "c90", "c", "full", """
int feat_c90_storage_extern = 1;
static int feat_c90_storage_static = 2;
int feat_c90_storage(void) {
    auto int a = 3;
    register int b = 4;
    return a + b + feat_c90_storage_extern + feat_c90_storage_static;
}
"""),
    ("C90.QUALIFIERS", "c90", "c", "full", """
int feat_c90_qualifiers(void) {
    const int c = 1;
    volatile int v = 2;
    const volatile int cv = 3;
    return c + v + cv;
}
"""),
    ("C90.BITFIELDS", "c90", "c", "full", """
struct feat_c90_bitfields {
    unsigned int a : 3;
    unsigned int b : 5;
    int c : 4;
};
int feat_c90_bitfields(void) {
    struct feat_c90_bitfields s;
    s.a = 1;
    s.b = 2;
    s.c = 3;
    return (int)(s.a + s.b + s.c);
}
"""),
    ("C90.INITIALIZERS", "c90", "c", "full", """
struct feat_c90_init_agg { int a; int b; char c[4]; };
int feat_c90_initializers(void) {
    int scalar = 5;
    int array[3] = {1, 2, 3};
    struct feat_c90_init_agg agg = {1, 2, "abc"};
    char text[6] = "hello";
    return scalar + array[1] + agg.a + text[0];
}
"""),
    ("C90.OPERATORS", "c90", "c", "full", """
int feat_c90_operators(int a, int b) {
    int r = a + b;
    r = a - b;
    r = a * b;
    r = a / b;
    r = a % b;
    r = a << 1;
    r = a >> 1;
    r = a & b;
    r = a | b;
    r = a ^ b;
    r = (a < b) + (a > b) + (a <= b) + (a >= b) + (a == b) + (a != b);
    r = (a && b) + (a || b);
    r = ~a;
    r = -a;
    r = +a;
    r = !a;
    return r;
}
"""),
    ("C90.ASSIGN_OPS", "c90", "c", "full", """
int feat_c90_assign_ops(int a) {
    int r = a;
    r += 1;
    r -= 2;
    r *= 3;
    r /= 4;
    r %= 5;
    r <<= 1;
    r >>= 1;
    r &= 7;
    r |= 8;
    r ^= 9;
    return r;
}
"""),
    ("C90.COMMA_CONDITIONAL", "c90", "c", "full", """
int feat_c90_comma_conditional(int a, int b) {
    int r = (a = 1, b = 2, a + b);
    int t = a ? b : r;
    return r + t;
}
"""),
    ("C90.SIZEOF_CAST", "c90", "c", "full", """
int feat_c90_sizeof_cast(void) {
    int x = 1;
    size_t s = sizeof(x);
    double d = (double)x;
    long l = (long)d;
    return (int)(s + d + l);
}
"""),
    ("C90.SUBSCRIPT_MEMBER", "c90", "c", "full", """
struct feat_c90_sm { int v; int arr[2]; };
int feat_c90_subscript_member(void) {
    struct feat_c90_sm s;
    int *p = s.arr;
    p[0] = 1;
    return s.v + s.arr[0] + p[0];
}
"""),
    ("C90.INC_DEC_UNARY", "c90", "c", "full", """
int feat_c90_inc_dec_unary(int a) {
    int r = a++;
    r = ++a;
    r = a--;
    r = --a;
    r = *&a;
    r = a++;
    return r;
}
"""),
    ("C90.STMT_IF_SWITCH", "c90", "c", "full", """
int feat_c90_stmt_if_switch(int a) {
    int r = 0;
    if (a > 0) {
        r = 1;
    } else if (a < 0) {
        r = 2;
    } else {
        r = 3;
    }
    switch (a) {
    case 0:
        r += 10;
        break;
    case 1:
        r += 20;
        break;
    default:
        r += 30;
        break;
    }
    return r;
}
"""),
    ("C90.STMT_WHILE_DOWHILE", "c90", "c", "full", """
int feat_c90_stmt_while_dowhile(int n) {
    int i = 0;
    int r = 0;
    while (i < n) {
        r += i;
        i++;
    }
    do {
        r++;
        i--;
    } while (i > 0);
    return r;
}
"""),
    ("C90.STMT_FOR", "c90", "c", "full", """
int feat_c90_stmt_for(int n) {
    int r = 0;
    int i;
    for (i = 0; i < n; i++) {
        r += i;
    }
    return r;
}
"""),
    ("C90.STMT_GOTO_LABEL", "c90", "c", "full", """
int feat_c90_stmt_goto_label(int a) {
    int r = 0;
    if (a > 0)
        goto feat_c90_skip;
    r = 1;
feat_c90_skip:
    r += 2;
    return r;
}
"""),
    ("C90.STMT_BREAK_CONTINUE", "c90", "c", "full", """
int feat_c90_stmt_break_continue(int n) {
    int r = 0;
    int i;
    for (i = 0; i < n; i++) {
        if (i == 2)
            continue;
        if (i == 5)
            break;
        r += i;
    }
    return r;
}
"""),
    ("C90.STMT_RETURN_NULL", "c90", "c", "full", """
int feat_c90_stmt_return_null(int a) {
    if (a > 0) {
        return 1;
    }
    return 0;
}
"""),
    ("C90.PREPROCESSOR", "c90", "c", "full", """
#define FEAT_C90_MACRO 3
#define FEAT_C90_FN(x) ((x) + FEAT_C90_MACRO)
#if defined(FEAT_C90_MACRO) && FEAT_C90_MACRO > 1
#define FEAT_C90_BRANCH 1
#else
#define FEAT_C90_BRANCH 0
#endif
int feat_c90_preprocessor(void) {
    return FEAT_C90_FN(1) + FEAT_C90_BRANCH;
}
"""),

    # ---- C99 ------------------------------------------------------------
    ("C99.LINE_COMMENT", "c99", "c", "full", """
// a line comment
int feat_c99_line_comment(void) {
    int x = 1; // trailing comment
    return x;
}
"""),
    ("C99.MIXED_DECL", "c99", "c", "full", """
int feat_c99_mixed_decl(void) {
    int a = 1;
    a = a + 1;
    int b = 2;
    return a + b;
}
"""),
    ("C99.FOR_DECL", "c99", "c", "full", """
int feat_c99_for_decl(int n) {
    int r = 0;
    for (int i = 0; i < n; i++) {
        r += i;
    }
    return r;
}
"""),
    ("C99.BOOL", "c99", "c", "full", """
int feat_c99_bool(int a) {
    _Bool b = a > 0;
    if (b) {
        return 1;
    }
    return 0;
}
"""),
    ("C99.LONG_LONG", "c99", "c", "full", """
long long feat_c99_long_long(void) {
    long long x = 1LL;
    unsigned long long y = 2ULL;
    return (int)(x + (long long)y);
}
"""),
    ("C99.COMPOUND_LITERAL", "c99", "c", "full", """
int feat_c99_compound_literal(void) {
    int *p = (int[]){1, 2, 3};
    return p[0] + p[2];
}
"""),
    ("C99.DESIGNATED_INIT", "c99", "c", "full", """
struct feat_c99_desig { int a; int b; int c; };
int feat_c99_designated_init(void) {
    struct feat_c99_desig s = {.a = 1, .c = 3};
    int arr[5] = {[1] = 10, [4] = 40};
    return s.a + s.c + arr[1] + arr[4];
}
"""),
    ("C99.VLA", "c99", "c", "full", """
int feat_c99_vla(int n) {
    int buf[n];
    int i;
    for (i = 0; i < n; i++) {
        buf[i] = i;
    }
    return buf[0];
}
"""),
    ("C99.FLEXIBLE_ARRAY", "c99", "c", "full", """
struct feat_c99_flex {
    int len;
    int data[];
};
int feat_c99_flexible_array(void) {
    struct feat_c99_flex *f = 0;
    return f ? f->len : 0;
}
"""),
    ("C99.STATIC_ARRAY_PARAM", "c99", "c", "full", """
int feat_c99_static_array_param(int a[static 4]) {
    return a[0];
}
"""),
    ("C99.RESTRICT", "c99", "c", "full", """
void feat_c99_restrict(int *restrict a, int *restrict b, int n) {
    int i;
    for (i = 0; i < n; i++) {
        a[i] = b[i];
    }
}
"""),
    ("C99.INLINE", "c99", "c", "full", """
inline int feat_c99_inline(int a) {
    return a + 1;
}
int feat_c99_inline_user(int a) {
    return feat_c99_inline(a);
}
"""),
    ("C99.COMPLEX", "c99", "c", "full", """
#include <complex.h>
double feat_c99_complex(void) {
    double complex z = 1.0 + 2.0 * I;
    return creal(z);
}
"""),    ("C99.HEX_FLOAT", "c99", "c", "full", """
double feat_c99_hex_float(void) {
    double h = 0x1p3;
    float f = 0x1.8p1f;
    return h + (double)f;
}
"""),
    ("C99.FUNC_NAME", "c99", "c", "full", """
const char *feat_c99_func_name(void) {
    return __func__;
}
"""),
    ("C99.VARIADIC_MACRO", "c99", "c", "full", """
#define FEAT_C99_VMAC(fmt, ...) feat_c99_vmac_impl(fmt, __VA_ARGS__)
static int feat_c99_vmac_impl(int a, int b) { return a + b; }
int feat_c99_variadic_macro(void) {
    return FEAT_C99_VMAC(1, 2);
}
"""),

    # ---- C11 ------------------------------------------------------------
    ("C11.STATIC_ASSERT", "c11", "c", "full", """
_Static_assert(sizeof(int) >= 2, "int too small");
int feat_c11_static_assert(void) {
    _Static_assert(1, "always true");
    return 1;
}
"""),
    ("C11.ALIGNAS", "c11", "c", "full", """
int feat_c11_alignas(void) {
    _Alignas(16) char buf[32];
    buf[0] = 1;
    return buf[0];
}
"""),
    ("C11.ALIGNOF", "c11", "c", "full", """
int feat_c11_alignof(void) {
    int a = _Alignof(int);
    int b = _Alignof(double);
    return a + (int)b;
}
"""),
    ("C11.ATOMIC", "c11", "c", "full", """
#include <stdatomic.h>
int feat_c11_atomic(void) {
    _Atomic int counter = 0;
    atomic_fetch_add(&counter, 1);
    return atomic_load(&counter);
}
"""),
    ("C11.GENERIC", "c11", "c", "full", """
#define FEAT_C11_TYPE(x) _Generic((x), int: 1, double: 2, char *: 3, default: 0)
int feat_c11_generic(void) {
    int i = 0;
    double d = 0;
    char *s = 0;
    return FEAT_C11_TYPE(i) + FEAT_C11_TYPE(d) + FEAT_C11_TYPE(s);
}
"""),
    ("C11.NORETURN", "c11", "c", "full", """
#include <stdlib.h>
_Noreturn void feat_c11_noreturn(void) {
    exit(1);
}
"""),
    ("C11.THREAD_LOCAL", "c11", "c", "full", """
_Thread_local int feat_c11_thread_local = 7;
int feat_c11_thread_local_use(void) {
    return feat_c11_thread_local;
}
"""),
    ("C11.ANON_STRUCT_UNION", "c11", "c", "full", """
struct feat_c11_anon {
    int a;
    union {
        int b;
        char c[4];
    };
    struct {
        int d;
        int e;
    } nested;
};
int feat_c11_anon_struct_union(void) {
    struct feat_c11_anon s;
    s.a = 1;
    s.b = 2;
    s.nested.d = 3;
    return s.a + s.b + s.nested.d;
}
"""),
    ("C11.CHAR_LITERAL_PREFIX", "c11", "c", "full", """
int feat_c11_char_literal_prefix(void) {
    unsigned short b = u'b';
    unsigned int c = U'c';
    int d = L'd';
    return (int)b + (int)c + d;
}
"""),
    ("C11.STRING_LITERAL_PREFIX", "c11", "c", "full", """
const char *feat_c11_string_literal_prefix(void) {
    const char *a = u8"utf8";
    const unsigned short *b = u"utf16";
    const unsigned int *c = U"utf32";
    const int *d = L"wide";
    return a ? (const char *)b : (const char *)c ? (const char *)d : a;
}
"""),

    # ---- C17 ------------------------------------------------------------
    ("C17.BASELINE", "c17", "c", "full", """
int feat_c17_baseline(void) {
    int x = 1;
    for (int i = 0; i < 3; i++) {
        x += i;
    }
    return x;
}
"""),

    # ---- C23 ------------------------------------------------------------
    ("C23.BOOL_KEYWORD", "c23", "c", "full", """
int feat_c23_bool_keyword(void) {
    bool b = true;
    if (b) {
        return 1;
    }
    return 0;
}
"""),
    ("C23.TRUE_FALSE", "c23", "c", "full", """
int feat_c23_true_false(void) {
    int t = true;
    int f = false;
    return t + f;
}
"""),
    ("C23.STATIC_ASSERT_KEYWORD", "c23", "c", "full", """
static_assert(sizeof(int) >= 2);
int feat_c23_static_assert_keyword(void) {
    static_assert(1);
    return 1;
}
"""),
    ("C23.ALIGNAS_KEYWORD", "c23", "c", "full", """
int feat_c23_alignas_keyword(void) {
    alignas(16) char buf[32];
    buf[0] = 1;
    return buf[0];
}
"""),
    ("C23.ALIGNOF_KEYWORD", "c23", "c", "full", """
int feat_c23_alignof_keyword(void) {
    int a = alignof(int);
    int b = alignof(double);
    return a + (int)b;
}
"""),
    ("C23.THREAD_LOCAL_KEYWORD", "c23", "c", "full", """
thread_local int feat_c23_thread_local = 7;
int feat_c23_thread_local_use(void) {
    return feat_c23_thread_local;
}
"""),
    ("C23.CONSTEXPR", "c23", "c", "full", """
constexpr int feat_c23_constexpr_value = 42;
int feat_c23_constexpr(void) {
    constexpr int local = 7;
    return feat_c23_constexpr_value + local;
}
"""),
    ("C23.TYPEOF", "c23", "c", "full", """
int feat_c23_typeof(void) {
    int x = 5;
    typeof(x) y = x + 1;
    return y;
}
"""),
    ("C23.TYPEOF_UNQUAL", "c23", "c", "full", """
int feat_c23_typeof_unqual(void) {
    const int x = 5;
    typeof_unqual(x) y = 6;
    return y;
}
"""),
    ("C23.NULLPTR", "c23", "c", "full", """
int feat_c23_nullptr(void) {
    void *p = nullptr;
    return p == nullptr ? 1 : 0;
}
"""),
    ("C23.ATTR_DEPRECATED", "c23", "c", "full", """
[[deprecated]] int feat_c23_attr_deprecated(void) {
    return 1;
}
"""),
    ("C23.ATTR_NODISCARD", "c23", "c", "full", """
[[nodiscard]] int feat_c23_attr_nodiscard(void) {
    return 1;
}
"""),
    ("C23.ATTR_MAYBE_UNUSED", "c23", "c", "full", """
int feat_c23_attr_maybe_unused(void) {
    [[maybe_unused]] int unused_local = 1;
    return 2;
}
"""),
    ("C23.ATTR_FALLTHROUGH", "c23", "c", "full", """
int feat_c23_attr_fallthrough(int a) {
    int r = 0;
    switch (a) {
    case 0:
        r += 1;
        [[fallthrough]];
    case 1:
        r += 2;
        break;
    default:
        r += 3;
        break;
    }
    return r;
}
"""),
    ("C23.AUTO_TYPE", "c23", "c", "full", """
int feat_c23_auto_type(void) {
    auto x = 5;
    auto y = x + 1;
    return y;
}
"""),
    ("C23.ELIFDEF", "c23", "c", "full", """
#define FEAT_C23_ELIFDEF_A 1
#ifdef FEAT_C23_ELIFDEF_A
#define FEAT_C23_ELIFDEF_R 1
#elifdef FEAT_C23_ELIFDEF_B
#define FEAT_C23_ELIFDEF_R 2
#else
#define FEAT_C23_ELIFDEF_R 3
#endif
int feat_c23_elifdef(void) {
    return FEAT_C23_ELIFDEF_R;
}
"""),
    ("C23.ELIFNDEF", "c23", "c", "full", """
#ifdef FEAT_C23_ELIFNDEF_MISSING
#define FEAT_C23_ELIFNDEF_R 1
#elifndef FEAT_C23_ELIFNDEF_MISSING
#define FEAT_C23_ELIFNDEF_R 2
#else
#define FEAT_C23_ELIFNDEF_R 3
#endif
int feat_c23_elifndef(void) {
    return FEAT_C23_ELIFNDEF_R;
}
"""),
    ("C23.EMBED", "c23", "c", "full", """
int feat_c23_embed(void) {
    static const unsigned char data[] = {
#embed "embed_payload.bin"
    };
    return (int)data[0];
}
"""),
    ("C23.HAS_INCLUDE", "c23", "c", "full", """
#if __has_include(<stddef.h>)
#define FEAT_C23_HAS_INCLUDE 1
#else
#define FEAT_C23_HAS_INCLUDE 0
#endif
int feat_c23_has_include(void) {
    return FEAT_C23_HAS_INCLUDE;
}
"""),
    ("C23.VA_OPT", "c23", "c", "full", """
#define FEAT_C23_VA_OPT(fmt, ...) fmt __VA_OPT__(,) __VA_ARGS__
int feat_c23_va_opt(void) {
    return 1;
}
"""),
    ("C23.BINARY_LITERAL", "c23", "c", "full", """
int feat_c23_binary_literal(void) {
    int a = 0b1010;
    int b = 0B0101;
    return a + b;
}
"""),
    ("C23.U8_CHAR_LITERAL", "c23", "c", "full", """
int feat_c23_u8_char_literal(void) {
    unsigned char a = u8'a';
    return (int)a;
}
"""),
    ("C23.DIGIT_SEPARATOR", "c23", "c", "full", """
int feat_c23_digit_separator(void) {
    int a = 1'000'000;
    long b = 1'000'000L;
    return (int)(a + b);
}
"""),
    ("C23.EMPTY_INIT", "c23", "c", "full", """
struct feat_c23_empty { int a; int b; };
int feat_c23_empty_init(void) {
    struct feat_c23_empty s = {};
    int arr[3] = {};
    return s.a + arr[0];
}
"""),
    ("C23.UNNAMED_PARAM", "c23", "c", "full", """
int feat_c23_unnamed_param(int, double) {
    return 1;
}
"""),
    ("C23.BITINT", "c23", "c", "full", """
int feat_c23_bitint(void) {
    _BitInt(32) a = 5;
    unsigned _BitInt(16) b = 3;
    return (int)(a + b);
}
"""),
    ("C23.ENUM_FIXED_TYPE", "c23", "c", "full", """
enum feat_c23_enum_fixed : unsigned char {
    FEAT_C23_ENUM_A = 1,
    FEAT_C23_ENUM_B = 2
};
int feat_c23_enum_fixed_type(void) {
    enum feat_c23_enum_fixed e = FEAT_C23_ENUM_B;
    return (int)e;
}
"""),
    ("C23.WARNING_DIRECTIVE", "c23", "c", "full", """
int feat_c23_warning_directive(void) {
    return 1;
}
#pragma GCC warning "an intentional R618 probe"
"""),
    ("C23.STATIC_COMPOUND_LITERAL", "c23", "c", "full", """
int feat_c23_static_compound_literal(void) {
    static int *p = (static int[]){1, 2, 3};
    return p[0];
}
"""),
]

# --------------------------------------------------------------------------
# C++ features
# --------------------------------------------------------------------------

CXX = [
    # ---- C++98 ----------------------------------------------------------
    ("CPP98.CLASS", "cpp98", "c++", "full", """
class feat_cpp98_class {
public:
    int v;
    int get() { return v; }
};
int feat_cpp98_class(void) {
    feat_cpp98_class c;
    c.v = 1;
    return c.get();
}
"""),
    ("CPP98.ACCESS", "cpp98", "c++", "full", """
class feat_cpp98_access {
private:
    int priv;
protected:
    int prot;
public:
    int pub;
    int get() { return priv + prot + pub; }
};
int feat_cpp98_access(void) {
    feat_cpp98_access a;
    a.pub = 1;
    return a.get();
}
"""),
    ("CPP98.CTOR_DTOR", "cpp98", "c++", "full", """
class feat_cpp98_ctor_dtor {
public:
    int v;
    feat_cpp98_ctor_dtor() { v = 0; }
    feat_cpp98_ctor_dtor(int a) { v = a; }
    ~feat_cpp98_ctor_dtor() { v = 0; }
};
int feat_cpp98_ctor_dtor(void) {
    feat_cpp98_ctor_dtor a;
    feat_cpp98_ctor_dtor b(3);
    return a.v + b.v;
}
"""),
    ("CPP98.CTOR_INIT_LIST", "cpp98", "c++", "full", """
class feat_cpp98_ctor_init {
public:
    int a;
    int b;
    feat_cpp98_ctor_init(int x, int y) : a(x), b(y) {}
};
int feat_cpp98_ctor_init_list(void) {
    feat_cpp98_ctor_init c(1, 2);
    return c.a + c.b;
}
"""),
    ("CPP98.THIS", "cpp98", "c++", "full", """
class feat_cpp98_this {
public:
    int v;
    feat_cpp98_this *self() { return this; }
};
int feat_cpp98_this(void) {
    feat_cpp98_this c;
    c.v = 1;
    return c.self()->v;
}
"""),
    ("CPP98.OPERATOR_OVERLOAD", "cpp98", "c++", "full", """
struct feat_cpp98_operator {
    int v;
    feat_cpp98_operator operator+(const feat_cpp98_operator &o) const {
        feat_cpp98_operator r;
        r.v = v + o.v;
        return r;
    }
    feat_cpp98_operator &operator+=(const feat_cpp98_operator &o) {
        v += o.v;
        return *this;
    }
    bool operator==(const feat_cpp98_operator &o) const { return v == o.v; }
};
int feat_cpp98_operator_overload(void) {
    feat_cpp98_operator a;
    a.v = 1;
    feat_cpp98_operator b;
    b.v = 2;
    feat_cpp98_operator c = a + b;
    c += a;
    return c.v + (a == b ? 1 : 0);
}
"""),
    ("CPP98.INHERITANCE", "cpp98", "c++", "full", """
class feat_cpp98_base {
public:
    int base_value() { return 1; }
};
class feat_cpp98_derived : public feat_cpp98_base {
public:
    int derived_value() { return base_value() + 1; }
};
int feat_cpp98_inheritance(void) {
    feat_cpp98_derived d;
    return d.derived_value();
}
"""),
    ("CPP98.VIRTUAL_PURE", "cpp98", "c++", "full", """
class feat_cpp98_base {
public:
    virtual int value() { return 1; }
    virtual ~feat_cpp98_base() {}
};
class feat_cpp98_derived : public feat_cpp98_base {
public:
    virtual int value() { return 2; }
};
int feat_cpp98_virtual_pure(void) {
    feat_cpp98_base *p = new feat_cpp98_derived();
    int r = p->value();
    delete p;
    return r;
}
"""),
    ("CPP98.STATIC_MEMBER", "cpp98", "c++", "full", """
class feat_cpp98_static_member {
public:
    static int total;
    static int get() { return total; }
};
int feat_cpp98_static_member::total = 0;
int feat_cpp98_static_member(void) {
    feat_cpp98_static_member::total = 3;
    return feat_cpp98_static_member::get();
}
"""),
    ("CPP98.CONST_MUTABLE", "cpp98", "c++", "full", """
class feat_cpp98_const_mutable {
public:
    const int fixed;
    mutable int cached;
    feat_cpp98_const_mutable() : fixed(1), cached(0) {}
    int get() const { return fixed; }
    void bump() { cached++; }
};
int feat_cpp98_const_mutable(void) {
    feat_cpp98_const_mutable c;
    c.bump();
    return c.get();
}
"""),
    ("CPP98.REFERENCES", "cpp98", "c++", "full", """
void feat_cpp98_ref_write(int &out, int in) {
    out = in;
}
int feat_cpp98_references(void) {
    int x = 0;
    feat_cpp98_ref_write(x, 5);
    return x;
}
"""),
    ("CPP98.DEFAULT_ARG", "cpp98", "c++", "full", """
int feat_cpp98_default_arg(int a, int b = 2) {
    return a + b;
}
int feat_cpp98_default_arg(void) {
    return feat_cpp98_default_arg(1) + feat_cpp98_default_arg(1, 3);
}
"""),
    ("CPP98.NEW_DELETE", "cpp98", "c++", "full", """
int feat_cpp98_new_delete(void) {
    int *p = new int(5);
    int v = *p;
    delete p;
    return v;
}
"""),
    ("CPP98.NEW_ARRAY", "cpp98", "c++", "full", """
int feat_cpp98_new_array(void) {
    int *a = new int[4];
    a[0] = 1;
    int v = a[0];
    delete[] a;
    return v;
}
"""),
    ("CPP98.TRY_CATCH_THROW", "cpp98", "c++", "full", """
int feat_cpp98_try_catch_throw(int x) {
    try {
        if (x > 0) {
            throw x;
        }
        return 1;
    } catch (int e) {
        return e;
    }
}
"""),
    ("CPP98.EXCEPTION_SPEC", "cpp98", "c++", "full", """
void feat_cpp98_exception_spec() throw(int) {
    throw 1;
}
int feat_cpp98_exception_spec_use(void) {
    return 0;
}
"""),
    ("CPP98.NAMESPACE", "cpp98", "c++", "full", """
namespace feat_cpp98_ns {
int helper(int x) { return x + 1; }
struct box { int v; };
}
int feat_cpp98_namespace(void) {
    feat_cpp98_ns::box b;
    b.v = 1;
    return feat_cpp98_ns::helper(b.v);
}
"""),
    ("CPP98.TEMPLATES", "cpp98", "c++", "full", """
template <typename T> T feat_cpp98_tmpl_add(T a, T b) { return a + b; }
template <typename T> struct feat_cpp98_tmpl_box {
    T value;
    T get() const { return value; }
};
int feat_cpp98_templates(void) {
    feat_cpp98_tmpl_box<int> b;
    b.value = 1;
    return feat_cpp98_tmpl_add(1, 2) + b.get();
}
"""),
    ("CPP98.INLINE", "cpp98", "c++", "full", """
inline int feat_cpp98_inline(int a) {
    return a + 1;
}
int feat_cpp98_inline(void) {
    return feat_cpp98_inline(1);
}
"""),
    ("CPP98.TYPEID", "cpp98", "c++", "full", """
#include <typeinfo>
int feat_cpp98_typeid(int x) {
    const std::type_info &t = typeid(x);
    return (int)t.hash_code();
}
"""),
    ("CPP98.CASTS", "cpp98", "c++", "full", """
class feat_cpp98_polymorphic {
public:
    virtual ~feat_cpp98_polymorphic() {}
    virtual int id() { return 1; }
};
int feat_cpp98_casts(double d, void *v, feat_cpp98_polymorphic *p) {
    int a = static_cast<int>(d);
    int b = reinterpret_cast<int>(v);
    const int *cp = &a;
    int *q = const_cast<int *>(cp);
    feat_cpp98_polymorphic *r = dynamic_cast<feat_cpp98_polymorphic *>(p);
    return a + b + *q + (r == 0 ? 0 : r->id());
}
"""),
    ("CPP98.USING_DECL", "cpp98", "c++", "full", """
namespace feat_cpp98_using_ns {
int value() { return 7; }
}
using feat_cpp98_using_ns::value;
int feat_cpp98_using_decl(void) {
    return value();
}
"""),
    ("CPP98.FRIEND", "cpp98", "c++", "full", """
class feat_cpp98_friend {
    int secret;
public:
    void set(int v) { secret = v; }
    friend int feat_cpp98_friend_get(feat_cpp98_friend &f);
};
int feat_cpp98_friend_get(feat_cpp98_friend &f) {
    return f.secret;
}
int feat_cpp98_friend(void) {
    feat_cpp98_friend f;
    f.set(1);
    return feat_cpp98_friend_get(f);
}
"""),
    ("CPP98.EXPLICIT", "cpp98", "c++", "full", """
class feat_cpp98_explicit {
    int v;
public:
    explicit feat_cpp98_explicit(int a) : v(a) {}
    int get() const { return v; }
};
int feat_cpp98_explicit(void) {
    feat_cpp98_explicit e(4);
    return e.get();
}
"""),
    ("CPP98.NESTED_CLASS", "cpp98", "c++", "full", """
class feat_cpp98_outer {
    class feat_cpp98_inner {
    public:
        int v;
    };
public:
    int make() {
        feat_cpp98_inner i;
        i.v = 1;
        return i.v;
    }
};
int feat_cpp98_nested_class(void) {
    feat_cpp98_outer o;
    return o.make();
}
"""),
    ("CPP98.CONVERSION_OP", "cpp98", "c++", "full", """
class feat_cpp98_conversion {
    int v;
public:
    feat_cpp98_conversion(int a) : v(a) {}
    operator int() const { return v; }
};
int feat_cpp98_conversion_op(void) {
    feat_cpp98_conversion c(3);
    int i = c;
    return i;
}
"""),
    ("CPP98.OPERATOR_ARROW", "cpp98", "c++", "full", """
struct feat_cpp98_arrow_target { int v; };
class feat_cpp98_arrow {
public:
    feat_cpp98_arrow_target target;
    feat_cpp98_arrow_target *operator->() { return &target; }
};
int feat_cpp98_operator_arrow(void) {
    feat_cpp98_arrow a;
    a->v = 2;
    return a->v;
}
"""),
    ("CPP98.OVERLOAD_RESOLUTION", "cpp98", "c++", "full", """
int feat_cpp98_overload(int x) { return x; }
double feat_cpp98_overload(double x) { return x; }
int feat_cpp98_overload_resolution(void) {
    return feat_cpp98_overload(1) + (int)feat_cpp98_overload(1.0);
}
"""),
    ("CPP98.TYPENAME", "cpp98", "c++", "full", """
#include <vector>
template <typename T> void feat_cpp98_typename(std::vector<T> &v) {
    typename std::vector<T>::iterator it = v.begin();
    (void)it;
}
int feat_cpp98_typename(void) {
    std::vector<int> v;
    feat_cpp98_typename(v);
    return 0;
}
"""),

    # ---- C++11 ----------------------------------------------------------
    ("CPP11.AUTO", "cpp11", "c++", "full", """
int feat_cpp11_auto(int x) {
    auto y = x + 1;
    auto *p = &y;
    return *p;
}
"""),
    ("CPP11.RANGE_FOR", "cpp11", "c++", "full", """
int feat_cpp11_range_for(void) {
    int sum = 0;
    int data[4] = {1, 2, 3, 4};
    for (int v : data) {
        sum += v;
    }
    return sum;
}
"""),
    ("CPP11.LAMBDA", "cpp11", "c++", "full", """
int feat_cpp11_lambda(int n) {
    int captured = n * 2;
    int result = 0;
    auto add = [&](int v) { result = v + captured; };
    add(1);
    return result;
}
"""),
    ("CPP11.LAMBDA_CAPTURE_ALL", "cpp11", "c++", "full", """
int feat_cpp11_lambda_capture_all(int n) {
    int local = n;
    int total = 0;
    auto f = [=]() mutable { total += local; };
    f();
    auto g = [&]() { total += local; };
    g();
    return total;
}
"""),
    ("CPP11.NULLPTR", "cpp11", "c++", "full", """
int feat_cpp11_nullptr(void) {
    int *p = nullptr;
    return p == nullptr ? 1 : 0;
}
"""),
    ("CPP11.CONSTEXPR", "cpp11", "c++", "full", """
constexpr int feat_cpp11_constexpr_value = 42;
constexpr int feat_cpp11_constexpr_fn(int x) { return x * 2; }
int feat_cpp11_constexpr(void) {
    return feat_cpp11_constexpr_value + feat_cpp11_constexpr_fn(2);
}
"""),
    ("CPP11.DECLTYPE", "cpp11", "c++", "full", """
int feat_cpp11_decltype(int x) {
    decltype(x) y = x + 1;
    decltype(x + 1) z = 2;
    return y + z;
}
"""),
    ("CPP11.NOEXCEPT", "cpp11", "c++", "full", """
int feat_cpp11_noexcept(int x) noexcept {
    return x;
}
int feat_cpp11_noexcept_operator(int x) {
    return noexcept(x) ? 1 : 0;
}
"""),
    ("CPP11.STATIC_ASSERT", "cpp11", "c++", "full", """
static_assert(sizeof(int) >= 2, "int too small");
int feat_cpp11_static_assert(void) {
    static_assert(1, "always true");
    return 1;
}
"""),
    ("CPP11.THREAD_LOCAL", "cpp11", "c++", "full", """
thread_local int feat_cpp11_thread_local = 7;
int feat_cpp11_thread_local_use(void) {
    return feat_cpp11_thread_local;
}
"""),
    ("CPP11.ALIGNAS_ALIGNOF", "cpp11", "c++", "full", """
struct feat_cpp11_alignas {
    alignas(16) char buf[16];
};
int feat_cpp11_alignas_alignof(void) {
    feat_cpp11_alignas a;
    a.buf[0] = 1;
    return a.buf[0] + (int)alignof(int);
}
"""),
    ("CPP11.CHAR16_32", "cpp11", "c++", "full", """
int feat_cpp11_char16_32(void) {
    char16_t a = u'a';
    char32_t b = U'b';
    return (int)a + (int)b;
}
"""),
    ("CPP11.RAW_STRING", "cpp11", "c++", "full", """
const char *feat_cpp11_raw_string(void) {
    const char *s = R"(raw "string" with \n)";
    return s;
}
"""),
    ("CPP11.USER_DEFINED_LITERAL", "cpp11", "c++", "full", """
int operator""_km(unsigned long long x) {
    return (int)(x * 1000);
}
int feat_cpp11_user_defined_literal(void) {
    return 1_km;
}
"""),
    ("CPP11.VARIADIC_TEMPLATE", "cpp11", "c++", "full", """
template <typename... Args> int feat_cpp11_variadic(Args... args) {
    return sizeof...(args);
}
int feat_cpp11_variadic_template(void) {
    return feat_cpp11_variadic(1, 2, 3);
}
"""),
    ("CPP11.TEMPLATE_ALIAS", "cpp11", "c++", "full", """
#include <vector>
template <typename T> using feat_cpp11_alias = std::vector<T>;
int feat_cpp11_template_alias(void) {
    feat_cpp11_alias<int> v;
    v.push_back(1);
    return (int)v.size();
}
"""),
    ("CPP11.OVERRIDE_FINAL", "cpp11", "c++", "full", """
class feat_cpp11_base {
public:
    virtual int value() { return 1; }
    virtual ~feat_cpp11_base() {}
};
class feat_cpp11_derived : public feat_cpp11_base {
public:
    int value() override { return 2; }
};
class feat_cpp11_final : public feat_cpp11_derived {
public:
    int value() final { return 3; }
};
int feat_cpp11_override_final(void) {
    feat_cpp11_base *p = new feat_cpp11_final();
    int r = p->value();
    delete p;
    return r;
}
"""),
    ("CPP11.DELEGATING_CTOR", "cpp11", "c++", "full", """
class feat_cpp11_delegating {
public:
    int a;
    int b;
    feat_cpp11_delegating() : a(0), b(0) {}
    feat_cpp11_delegating(int x) : feat_cpp11_delegating() { a = x; }
};
int feat_cpp11_delegating_ctor(void) {
    feat_cpp11_delegating c(3);
    return c.a + c.b;
}
"""),
    ("CPP11.INHERITED_CTOR", "cpp11", "c++", "full", """
class feat_cpp11_inherited_base {
public:
    int v;
    feat_cpp11_inherited_base(int a) : v(a) {}
};
class feat_cpp11_inherited : public feat_cpp11_inherited_base {
public:
    using feat_cpp11_inherited_base::feat_cpp11_inherited_base;
};
int feat_cpp11_inherited_ctor(void) {
    feat_cpp11_inherited c(5);
    return c.v;
}
"""),
    ("CPP11.DEFAULT_DELETE", "cpp11", "c++", "full", """
class feat_cpp11_default_delete {
public:
    int v;
    feat_cpp11_default_delete() = default;
    feat_cpp11_default_delete(const feat_cpp11_default_delete &) = delete;
};
int feat_cpp11_default_delete(void) {
    feat_cpp11_default_delete d;
    d.v = 1;
    return d.v;
}
"""),
    ("CPP11.USING_ALIAS", "cpp11", "c++", "full", """
using feat_cpp11_int = int;
int feat_cpp11_using_alias(void) {
    feat_cpp11_int x = 3;
    return x;
}
"""),
    ("CPP11.ENUM_CLASS", "cpp11", "c++", "full", """
enum class feat_cpp11_color { red, green };
enum struct feat_cpp11_shape { circle };
int feat_cpp11_enum_class(feat_cpp11_color c) {
    feat_cpp11_color local = feat_cpp11_color::red;
    return (int)c + (int)local;
}
"""),
    ("CPP11.INIT_LIST", "cpp11", "c++", "full", """
#include <initializer_list>
int feat_cpp11_sum(std::initializer_list<int> l) {
    int s = 0;
    for (int v : l) {
        s += v;
    }
    return s;
}
int feat_cpp11_init_list(void) {
    return feat_cpp11_sum({1, 2, 3});
}
"""),
    ("CPP11.REF_QUALIFIER", "cpp11", "c++", "full", """
class feat_cpp11_ref_qualifier {
public:
    int v;
    int get() & { return v; }
    int get() const & { return v; }
};
int feat_cpp11_ref_qualifier(void) {
    feat_cpp11_ref_qualifier c;
    c.v = 1;
    return c.get();
}
"""),

    # ---- C++14 ----------------------------------------------------------
    ("CPP14.GENERIC_LAMBDA", "cpp14", "c++", "full", """
int feat_cpp14_generic_lambda(int n) {
    auto f = [](auto x) { return x + 1; };
    auto g = [](auto x, auto y) { return x + y; };
    return f(n) + g(n, 1);
}
"""),
    ("CPP14.LAMBDA_INIT_CAPTURE", "cpp14", "c++", "full", """
int feat_cpp14_lambda_init_capture(int n) {
    int total = 0;
    auto f = [total = n * 2]() mutable { total += 1; return total; };
    return f();
}
"""),
    ("CPP14.RELAXED_CONSTEXPR", "cpp14", "c++", "full", """
constexpr int feat_cpp14_relaxed(int n) {
    int r = 0;
    for (int i = 0; i < n; i++) {
        r += i;
    }
    return r;
}
int feat_cpp14_relaxed_constexpr(void) {
    return feat_cpp14_relaxed(3);
}
"""),
    ("CPP14.BINARY_LITERAL", "cpp14", "c++", "full", """
int feat_cpp14_binary_literal(void) {
    int a = 0b1010;
    int b = 0B0101;
    return a + b;
}
"""),
    ("CPP14.DIGIT_SEPARATOR", "cpp14", "c++", "full", """
int feat_cpp14_digit_separator(void) {
    int a = 1'000'000;
    long b = 1'000'000L;
    return (int)(a + b);
}
"""),
    ("CPP14.ATTRIBUTE_DEPRECATED", "cpp14", "c++", "full", """
[[deprecated]] int feat_cpp14_attr_deprecated(void) {
    return 1;
}
"""),
    ("CPP14.VARIABLE_TEMPLATE", "cpp14", "c++", "full", """
template <typename T> constexpr T feat_cpp14_var_template = T(3);
int feat_cpp14_variable_template(void) {
    return (int)feat_cpp14_var_template<int>;
}
"""),
    ("CPP14.HAS_INCLUDE", "cpp14", "c++", "full", """
#if __has_include(<vector>)
#define FEAT_CPP14_HAS_INCLUDE 1
#else
#define FEAT_CPP14_HAS_INCLUDE 0
#endif
int feat_cpp14_has_include(void) {
    return FEAT_CPP14_HAS_INCLUDE;
}
"""),

    # ---- C++17 ----------------------------------------------------------
    ("CPP17.STRUCTURED_BINDING", "cpp17", "c++", "full", """
int feat_cpp17_structured_binding(void) {
    int arr[2] = {1, 2};
    auto [a, b] = arr;
    return a + b;
}
"""),
    ("CPP17.IF_INIT", "cpp17", "c++", "full", """
int feat_cpp17_if_init(int n) {
    if (int v = n * 2; v > 4) {
        return v;
    }
    return 0;
}
"""),
    ("CPP17.SWITCH_INIT", "cpp17", "c++", "full", """
int feat_cpp17_switch_init(int n) {
    switch (int v = n; v) {
    case 1:
        return 10;
    default:
        return 20;
    }
}
"""),
    ("CPP17.INLINE_VARIABLE", "cpp17", "c++", "full", """
inline int feat_cpp17_inline_variable = 5;
int feat_cpp17_inline_variable_use(void) {
    return feat_cpp17_inline_variable;
}
"""),
    ("CPP17.CONSTEXPR_IF", "cpp17", "c++", "full", """
template <int N> constexpr int feat_cpp17_constexpr_if(void) {
    if constexpr (N > 0) {
        return 1;
    } else {
        return 2;
    }
}
int feat_cpp17_constexpr_if_use(void) {
    return feat_cpp17_constexpr_if<1>();
}
"""),
    ("CPP17.FOLD_EXPRESSION", "cpp17", "c++", "full", """
template <typename... Args> int feat_cpp17_fold(Args... args) {
    return (args + ... + 0);
}
int feat_cpp17_fold_expression(void) {
    return feat_cpp17_fold(1, 2, 3);
}
"""),
    ("CPP17.AUTO_TEMPLATE_PARAM", "cpp17", "c++", "full", """
template <auto N> int feat_cpp17_auto_template_param() {
    return (int)N;
}
int feat_cpp17_auto_template_param_use(void) {
    return feat_cpp17_auto_template_param<3>();
}
"""),
    ("CPP17.ATTR_NODISCARD", "cpp17", "c++", "full", """
[[nodiscard]] int feat_cpp17_attr_nodiscard(void) {
    return 1;
}
"""),
    ("CPP17.ATTR_MAYBE_UNUSED", "cpp17", "c++", "full", """
int feat_cpp17_attr_maybe_unused(void) {
    [[maybe_unused]] int unused_local = 1;
    return 2;
}
"""),
    ("CPP17.ATTR_FALLTHROUGH", "cpp17", "c++", "full", """
int feat_cpp17_attr_fallthrough(int a) {
    int r = 0;
    switch (a) {
    case 0:
        r += 1;
        [[fallthrough]];
    case 1:
        r += 2;
        break;
    default:
        r += 3;
        break;
    }
    return r;
}
"""),
    ("CPP17.NESTED_NAMESPACE", "cpp17", "c++", "full", """
namespace feat_cpp17_outer {
namespace inner {
int helper(int x) { return x + 1; }
}
}
int feat_cpp17_nested_namespace(void) {
    return feat_cpp17_outer::inner::helper(1);
}
"""),
    ("CPP17.STATIC_ASSERT_NO_MSG", "cpp17", "c++", "full", """
static_assert(sizeof(int) >= 2);
int feat_cpp17_static_assert_no_msg(void) {
    static_assert(1);
    return 1;
}
"""),
    ("CPP17.CTAD", "cpp17", "c++", "full", """
struct feat_cpp17_ctad {
    int v;
};
int feat_cpp17_ctad_use(void) {
    feat_cpp17_ctad c{1};
    return c.v;
}
"""),

    # ---- C++20 ----------------------------------------------------------
    ("CPP20.CONCEPT", "cpp20", "c++", "full", """
#include <concepts>
template <typename T>
concept feat_cpp20_addable = requires(T a, T b) { a + b; };
template <feat_cpp20_addable T> T feat_cpp20_concept(T a, T b) {
    return a + b;
}
int feat_cpp20_concept_use(void) {
    return feat_cpp20_concept(1, 2);
}
"""),
    ("CPP20.REQUIRES_EXPR", "cpp20", "c++", "full", """
template <typename T> int feat_cpp20_requires_expr(T a) {
    if constexpr (requires { a + a; }) {
        return 1;
    }
    return 0;
}
int feat_cpp20_requires_expr_use(void) {
    return feat_cpp20_requires_expr(1);
}
"""),
    ("CPP20.REQUIRES_CLAUSE", "cpp20", "c++", "full", """
template <typename T> int feat_cpp20_requires_clause(T a)
    requires requires(T x) { x + x; }
{
    return 1;
}
int feat_cpp20_requires_clause_use(void) {
    return feat_cpp20_requires_clause(1);
}
"""),
    ("CPP20.CONSTRAINED_TEMPLATE", "cpp20", "c++", "full", """
template <typename T>
concept feat_cpp20_addable = requires(T a, T b) { a + b; };
template <feat_cpp20_addable T> T feat_cpp20_constrained(T a) {
    return a + a;
}
int feat_cpp20_constrained_template(void) {
    return feat_cpp20_constrained(1);
}
"""),
    ("CPP20.MODULE", "cpp20", "c++", "parse", """
import feat_cpp20_mod;
int feat_cpp20_module(void) {
    return feat_cpp20_mod_value();
}
"""),
    ("CPP20.COROUTINE", "cpp20", "c++", "full", """
#include <coroutine>
struct feat_cpp20_coro {
    struct promise_type {
        int value;
        feat_cpp20_coro get_return_object() { return feat_cpp20_coro{}; }
        std::suspend_never initial_suspend() { return {}; }
        std::suspend_never final_suspend() noexcept { return {}; }
        void return_value(int v) { value = v; }
        void unhandled_exception() {}
        bool await_ready() { return false; }
        void await_suspend(std::suspend_never) {}
        int await_resume() { return value; }
    };
};
feat_cpp20_coro feat_cpp20_coro_fn(int n) {
    co_return n + 1;
}
int feat_cpp20_coroutine(void) {
    return 1;
}
"""),
    ("CPP20.SPACESHIP", "cpp20", "c++", "full", """
#include <compare>
struct feat_cpp20_spaceship {
    int v;
    std::strong_ordering operator<=>(const feat_cpp20_spaceship &o) const {
        return std::strong_ordering(v - o.v);
    }
};
int feat_cpp20_spaceship_use(void) {
    feat_cpp20_spaceship a{1};
    feat_cpp20_spaceship b{2};
    return (a < b) ? 1 : 0;
}
"""),
    ("CPP20.SPACESHIP_BUILTIN", "cpp20", "c++", "parse", """
#include <compare>
struct feat_cpp20_spaceship_builtin {
    int v;
    auto operator<=>(const feat_cpp20_spaceship_builtin &o) const {
        return v <=> o.v;
    }
};
int feat_cpp20_spaceship_builtin_use(void) {
    feat_cpp20_spaceship_builtin a{1};
    feat_cpp20_spaceship_builtin b{2};
    return (a < b) ? 1 : 0;
}
"""),
    ("CPP20.DESIGNATED_INIT", "cpp20", "c++", "full", """
struct feat_cpp20_desig {
    int a;
    int b;
};
int feat_cpp20_designated_init(void) {
    feat_cpp20_desig d{.a = 1, .b = 2};
    return d.a + d.b;
}
"""),
    ("CPP20.CONST_EVAL", "cpp20", "c++", "full", """
consteval int feat_cpp20_consteval(int x) {
    return x * 2;
}
int feat_cpp20_consteval_use(void) {
    return feat_cpp20_consteval(3);
}
"""),
    ("CPP20.CONST_INIT", "cpp20", "c++", "full", """
constinit int feat_cpp20_constinit = 5;
int feat_cpp20_constinit_use(void) {
    return feat_cpp20_constinit;
}
"""),
    ("CPP20.CONST_LAMBDA_CAPTURE", "cpp20", "c++", "full", """
int feat_cpp20_const_lambda_capture(int n) {
    const int captured = n;
    auto f = [captured]() { return captured + 1; };
    return f();
}
"""),
    ("CPP20.DEFAULT_TEMPLATE_ARG", "cpp20", "c++", "full", """
template <typename T = int> T feat_cpp20_default_template_arg(T a) {
    return a + 1;
}
int feat_cpp20_default_template_arg_use(void) {
    return feat_cpp20_default_template_arg(1);
}
"""),
    ("CPP20.CHAR8_T", "cpp20", "c++", "full", """
#include <cuchar>
int feat_cpp20_char8_t(void) {
    char8_t c = u8'a';
    return (int)c;
}
"""),
    ("CPP20.AGGREGATE_PARENS", "cpp20", "c++", "full", """
struct feat_cpp20_agg {
    int a;
    int b;
};
int feat_cpp20_aggregate_parens(void) {
    feat_cpp20_agg g(1, 2);
    return g.a + g.b;
}
"""),
    ("CPP20.ATTR_LIKELY", "cpp20", "c++", "full", """
int feat_cpp20_attr_likely(int a) {
    if (a > 0) [[likely]] {
        return 1;
    }
    return 0;
}
"""),
    ("CPP20.USING_ENUM", "cpp20", "c++", "full", """
enum class feat_cpp20_color { red, green };
int feat_cpp20_using_enum(void) {
    using enum feat_cpp20_color;
    return (int)red;
}
"""),
    ("CPP20.TEMPLATED_LAMBDA", "cpp20", "c++", "full", """
template <typename T> int feat_cpp20_templated_lambda(T a) {
    auto f = []<typename U>(U x) { return x + 1; };
    return f(a);
}
int feat_cpp20_templated_lambda_use(void) {
    return feat_cpp20_templated_lambda(1);
}
"""),
    ("CPP20.EXPLICIT_BOOL", "cpp20", "c++", "full", """
class feat_cpp20_explicit_bool {
    int v;
public:
    explicit operator bool() const { return v != 0; }
};
int feat_cpp20_explicit_bool(void) {
    feat_cpp20_explicit_bool b;
    return b ? 1 : 0;
}
"""),
    ("CPP20.NO_UNIQUE_ADDRESS", "cpp20", "c++", "full", """
struct feat_cpp20_no_unique_address {
    [[no_unique_address]] int empty;
    int v;
};
int feat_cpp20_no_unique_address(void) {
    feat_cpp20_no_unique_address s;
    s.v = 1;
    return s.v;
}
"""),

    # ---- C++23 ----------------------------------------------------------
    ("CPP23.IF_CONSTEVAL", "cpp23", "c++", "full", """
consteval bool feat_cpp23_is_one(int x) { return x == 1; }
int feat_cpp23_if_consteval(int x) {
    if consteval { feat_cpp23_is_one(x) } {
        return 1;
    }
    return 0;
}
"""),
    ("CPP23.ATTR_ASSUME", "cpp23", "c++", "full", """
int feat_cpp23_attr_assume(int a) {
    [[assume(a > 0)]];
    return a;
}
"""),
    ("CPP23.MULTIDIM_SUBSCRIPT", "cpp23", "c++", "full", """
struct feat_cpp23_multidim {
    int v;
    int operator[](int i, int j) const { return v + i + j; }
};
int feat_cpp23_multidim_subscript(void) {
    feat_cpp23_multidim m{1};
    return m[1, 2];
}
"""),
    ("CPP23.STATIC_OPERATOR_CALL", "cpp23", "c++", "full", """
struct feat_cpp23_static_operator {
    int v;
    static int operator()(int x) { return x + 1; }
};
int feat_cpp23_static_operator_call(void) {
    return feat_cpp23_static_operator{0}(1);
}
"""),
    ("CPP23.EXPLICIT_OBJECT_PARAM", "cpp23", "c++", "full", """
struct feat_cpp23_explicit_object {
    int v;
    int get(this feat_cpp23_explicit_object &self) { return self.v; }
};
int feat_cpp23_explicit_object_param(void) {
    feat_cpp23_explicit_object o{1};
    return o.get();
}
"""),
    ("CPP23.DEDUCING_THIS", "cpp23", "c++", "full", """
struct feat_cpp23_deducing_this {
    int v;
    int get(this auto &self) { return self.v; }
};
int feat_cpp23_deducing_this(void) {
    feat_cpp23_deducing_this o{1};
    return o.get();
}
"""),
    ("CPP23.AUTO_COPY", "cpp23", "c++", "full", """
int feat_cpp23_auto_copy(void) {
    int x = 5;
    auto y = auto(x);
    return y;
}
"""),
    ("CPP23.ELIFDEF", "cpp23", "c++", "full", """
#ifdef FEAT_CPP23_ELIFDEF_A
#define FEAT_CPP23_ELIFDEF_R 1
#elifdef FEAT_CPP23_ELIFDEF_B
#define FEAT_CPP23_ELIFDEF_R 2
#else
#define FEAT_CPP23_ELIFDEF_R 3
#endif
int feat_cpp23_elifdef(void) {
    return FEAT_CPP23_ELIFDEF_R;
}
"""),
    ("CPP23.LABEL_AT_END", "cpp23", "c++", "full", """
int feat_cpp23_label_at_end(int a) {
    if (a > 0)
        goto feat_cpp23_end;
    return 1;
feat_cpp23_end:
}
"""),
    ("CPP23.ATTR_DEPRECATED_MSG", "cpp23", "c++", "full", """
[[deprecated("use something else")]] int feat_cpp23_attr_deprecated_msg(void) {
    return 1;
}
"""),
    ("CPP23.CONDITIONAL_EXPLICIT", "cpp23", "c++", "full", """
class feat_cpp23_conditional_explicit {
    int v;
public:
    explicit(true) feat_cpp23_conditional_explicit(int a) : v(a) {}
    int get() const { return v; }
};
int feat_cpp23_conditional_explicit(void) {
    feat_cpp23_conditional_explicit e(4);
    return e.get();
}
"""),
]

# The `-std=` flag used for each standard level.
STD_FLAG = {
    "c90": "-std=c90",
    "c99": "-std=c99",
    "c11": "-std=c11",
    "c17": "-std=c17",
    "c23": "-std=c23",
    "cpp98": "-std=c++98",
    "cpp11": "-std=c++11",
    "cpp14": "-std=c++14",
    "cpp17": "-std=c++17",
    "cpp20": "-std=c++20",
    "cpp23": "-std=c++23",
}

SYMBOL_RE = re.compile(r"\bfeat_[A-Za-z0-9_]+\b")

# Keywords that can be followed by `(` but never name a function.
NOT_A_FUNCTION = {
    'if', 'for', 'while', 'switch', 'return', 'sizeof', 'catch', 'defined',
    'case', 'do', 'else', 'goto', 'break', 'continue', 'decltype', 'alignof',
    'static_assert', 'require', 'requires', 'co_await', 'co_yield', 'co_return',
    'noexcept', 'throw', 'new', 'delete', 'typeid', 'and', 'or', 'not',
}

# A function or method definition: a name, a parameter list, and a body.
# The trailing qualifiers are the ones a C++ method may carry between the
# parameter list and the opening brace.
QUALIFIERS = (r'(?:\s*(?:const|noexcept|override|final|volatile|&|&&|\s))*'
               r'(?:=\s*(?:default|delete)\s*)?')
FUNC_RE = re.compile(
    r'(?m)(?<![\w:.>])([A-Za-z_~][\w]*)\s*\(([^;{()]*(?:\([^()]*\)[^;{()]*)*)\)\s*'
    + QUALIFIERS + r'\{')
OPERATOR_RE = re.compile(
    r'(?m)(?<![\w:.>])operator\s*(\[[^\]]*\]|\(\)|[^\w\s(]+)\s*'
    r'\(([^;{()]*(?:\([^()]*\)[^;{()]*)*)\)\s*' + QUALIFIERS + r'\{')


def strip_noise(source):
    """Remove comments and string literals from a C/C++ source."""
    src = re.sub(r'/\*.*?\*/', ' ', source, flags=re.S)
    src = re.sub(r'//[^\n]*', ' ', src)
    src = re.sub(r'"(?:[^"\\]|\\.)*"', '""', src)
    src = re.sub(r"'(?:[^'\\]|\\.)*'", "''", src)
    return src


def symbols_of(source):
    """The functions and methods a corpus file defines.

    Class and namespace names are *not* returned: a class is verified
    through the methods it declares, and a class name is not a TAC
    function (its constructor may be implicit and therefore absent).
    """
    src = strip_noise(source)
    names = []
    for m in FUNC_RE.finditer(src):
        name = m.group(1)
        if name in NOT_A_FUNCTION or name in ('main',):
            continue
        if not name.startswith('feat_') and not name.startswith('~'):
            continue
        if name not in names:
            names.append(name)
    for m in OPERATOR_RE.finditer(src):
        name = 'operator' + m.group(1)
        if name not in names:
            names.append(name)
    # A destructor is spelled `~feat_x`; keep the base name too so the
    # probe can match either spelling.
    for name in list(names):
        if name.startswith('~'):
            base = name[1:]
            if base.startswith('feat_') and base not in names:
                names.append(base)
    return names


CLASS_RE = re.compile(r'\b(?:class|struct)\s+(feat_[A-Za-z0-9_]+)')
TOP_FN_RE = re.compile(
    r'(?m)^([A-Za-z_][A-Za-z0-9_:<>,*& \t]*?\b)(feat_[A-Za-z0-9_]+)'
    r'(\([^)]*\)[ \t]*\{)')


def rename_colliding_definitions(source):
    """Rename a free function that has the same name as a class.

    In C++ a class name is hidden by a function of the same name in the
    same scope, so ``feat_x c;`` then fails with "must use 'class' tag
    to refer to type 'feat_x'".  The corpus must not measure that
    accident of the probe's own naming, so the free function is renamed
    to ``<name>_use``.
    """
    classes = set(CLASS_RE.findall(source))
    if not classes:
        return source

    def repl(m):
        name = m.group(2)
        if name in classes:
            return m.group(1) + name + '_use' + m.group(3)
        return m.group(0)

    return TOP_FN_RE.sub(repl, source)


def write_corpus():
    rows = []
    for feature_id, std, lang, expect, source in C + CXX:
        stem = feature_id.replace('.', '_').lower()
        sub = 'c' if lang == 'c' else 'cxx'
        ext = '.c' if lang == 'c' else '.cpp'
        rel = '%s/%s%s' % (sub, stem, ext)
        path = os.path.join(OUT, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        source = rename_colliding_definitions(source)
        header = ('/* R618 feature probe: %s (%s).\n'
                  ' * One construct per file so a parse failure is attributable\n'
                  ' * to exactly one feature.  Do not edit by hand - regenerate\n'
                  ' * with fathom-clang/scripts/gen_feature_corpus.py. */\n'
                  % (feature_id, std))
        with io.open(path, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(header + source.lstrip('\n'))
        rows.append((feature_id, std, lang, rel, ','.join(symbols_of(source)), expect))

    # the `#embed` payload
    payload = os.path.join(OUT, 'c', 'embed_payload.bin')
    os.makedirs(os.path.dirname(payload), exist_ok=True)
    with io.open(payload, 'wb') as fh:
        fh.write(b'\x01\x02\x03\x04')

    # the module interface the C++20 module probe imports
    mod = os.path.join(OUT, 'cxx', 'feat_cpp20_mod.cppm')
    with io.open(mod, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write('export module feat_cpp20_mod;\n'
                 'export int feat_cpp20_mod_value() { return 7; }\n')

    manifest = os.path.join(OUT, 'manifest.tsv')
    with io.open(manifest, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write('# R618 C/C++ syntax feature corpus manifest.\n')
        fh.write('# id\tstd\tlang\tfile\tsymbols\texpect\n')
        for row in rows:
            fh.write('\t'.join(row) + '\n')
    return rows


def main():
    rows = write_corpus()
    print('wrote %d feature files + manifest under %s' % (len(rows), OUT))
    by_std = {}
    for r in rows:
        by_std[r[1]] = by_std.get(r[1], 0) + 1
    for k in sorted(by_std):
        print('  %-6s %d' % (k, by_std[k]))
    return 0


if __name__ == '__main__':
    sys.exit(main())
