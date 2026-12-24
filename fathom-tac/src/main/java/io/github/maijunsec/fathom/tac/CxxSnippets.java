/*
 * Copyright (c) 2026 maijun
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
package io.github.maijunsec.fathom.tac;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Centralised, pre-planned catalog of C/C++ snippet sources used by every
 * test in this module.
 *
 * <p>The catalog is the <b>single source of truth</b>: each snippet has
 * a stable id (e.g. {@code EXPR.BINARY.ADD}, {@code STMT.SWITCH.FALLTHROUGH})
 * and lives here. Tests <b>never inline their own source</b> — they look it
 * up via {@link #byId(String)}.</p>
 *
 * <p>See <a href="docs/CxxSnippets.md">CxxSnippets.md</a> for the full
 * catalog. This class mirrors the structure there.</p>
 */
public final class CxxSnippets {

    /** One catalog entry: a stable id + the raw C++ source. */
    public record Snippet(String id, String source) {}

    private static final Map<String, Snippet> BY_ID = buildCatalog();

    private CxxSnippets() {}

    /** Look up a snippet by its stable id. Throws if unknown. */
    public static Snippet byId(String id) {
        Snippet s = BY_ID.get(id);
        if (s == null) throw new IllegalArgumentException("unknown snippet id: " + id);
        return s;
    }

    /** All snippets, keyed by id. Unmodifiable. */
    public static Map<String, Snippet> allById() { return BY_ID; }

    /** All snippet ids in declaration order. */
    public static java.util.Set<String> allIds() { return Collections.unmodifiableSet(BY_ID.keySet()); }

    // ---------------------------------------------------------------
    //  Catalog — add new snippets here as the IR grows.
    // ---------------------------------------------------------------

    private static Map<String, Snippet> buildCatalog() {
        Map<String, Snippet> m = new LinkedHashMap<>();

        // -- TYPE.PRIMITIVE ----------------------------------------------------
        m.put("TYPE.PRIMITIVE.VOID",       snip("TYPE.PRIMITIVE.VOID",       "void x;"));
        m.put("TYPE.PRIMITIVE.BOOL",       snip("TYPE.PRIMITIVE.BOOL",       "bool b = true;"));
        m.put("TYPE.PRIMITIVE.CHAR",       snip("TYPE.PRIMITIVE.CHAR",       "char c = 'x';"));
        m.put("TYPE.PRIMITIVE.SCHAR",      snip("TYPE.PRIMITIVE.SCHAR",      "signed char c = -1;"));
        m.put("TYPE.PRIMITIVE.UCHAR",      snip("TYPE.PRIMITIVE.UCHAR",      "unsigned char c = 255;"));
        m.put("TYPE.PRIMITIVE.SHORT",      snip("TYPE.PRIMITIVE.SHORT",      "short s = 1;"));
        m.put("TYPE.PRIMITIVE.USHORT",     snip("TYPE.PRIMITIVE.USHORT",     "unsigned short s = 1;"));
        m.put("TYPE.PRIMITIVE.INT",        snip("TYPE.PRIMITIVE.INT",        "int i = 1;"));
        m.put("TYPE.PRIMITIVE.UINT",       snip("TYPE.PRIMITIVE.UINT",       "unsigned u = 1;"));
        m.put("TYPE.PRIMITIVE.LONG",       snip("TYPE.PRIMITIVE.LONG",       "long l = 1;"));
        m.put("TYPE.PRIMITIVE.ULONG",      snip("TYPE.PRIMITIVE.ULONG",      "unsigned long l = 1;"));
        m.put("TYPE.PRIMITIVE.LONGLONG",   snip("TYPE.PRIMITIVE.LONGLONG",   "long long ll = 1;"));
        m.put("TYPE.PRIMITIVE.ULONGLONG",  snip("TYPE.PRIMITIVE.ULONGLONG",  "unsigned long long ll = 1;"));
        m.put("TYPE.PRIMITIVE.INT128",     snip("TYPE.PRIMITIVE.INT128",     "__int128 i128 = 1;"));
        m.put("TYPE.PRIMITIVE.FLOAT",      snip("TYPE.PRIMITIVE.FLOAT",      "float f = 1.0f;"));
        m.put("TYPE.PRIMITIVE.DOUBLE",     snip("TYPE.PRIMITIVE.DOUBLE",     "double d = 1.0;"));
        m.put("TYPE.PRIMITIVE.LONGDOUBLE", snip("TYPE.PRIMITIVE.LONGDOUBLE", "long double ld = 1.0L;"));
        m.put("TYPE.PRIMITIVE.WCHAR",      snip("TYPE.PRIMITIVE.WCHAR",      "wchar_t w = L'x';"));
        m.put("TYPE.PRIMITIVE.CHAR16",     snip("TYPE.PRIMITIVE.CHAR16",     "char16_t c = u'x';"));
        m.put("TYPE.PRIMITIVE.CHAR32",     snip("TYPE.PRIMITIVE.CHAR32",     "char32_t c = U'x';"));

        // -- TYPE.AGGREGATE -----------------------------------------------------
        m.put("TYPE.AGGREGATE.ARRAY_1D",      snip("TYPE.AGGREGATE.ARRAY_1D",      "int a[10];"));
        m.put("TYPE.AGGREGATE.ARRAY_2D",      snip("TYPE.AGGREGATE.ARRAY_2D",      "int a[3][3];"));
        m.put("TYPE.AGGREGATE.STRUCT_SIMPLE", snip("TYPE.AGGREGATE.STRUCT_SIMPLE", "struct S { int x; int y; }; S s;"));
        m.put("TYPE.AGGREGATE.UNION",         snip("TYPE.AGGREGATE.UNION",         "union U { int i; float f; }; U u;"));
        m.put("TYPE.AGGREGATE.POINTER",       snip("TYPE.AGGREGATE.POINTER",       "int* p;"));
        m.put("TYPE.AGGREGATE.POINTER_TO_PTR",snip("TYPE.AGGREGATE.POINTER_TO_PTR","int** pp;"));
        m.put("TYPE.AGGREGATE.REFERENCE",     snip("TYPE.AGGREGATE.REFERENCE",     "int x = 1; int& r = x;"));
        m.put("TYPE.AGGREGATE.QUALIFIED_CONST",  snip("TYPE.AGGREGATE.QUALIFIED_CONST",  "const int* cp;"));
        m.put("TYPE.AGGREGATE.QUALIFIED_VOLATILE",snip("TYPE.AGGREGATE.QUALIFIED_VOLATILE","volatile int* vp;"));
        m.put("TYPE.AGGREGATE.ATOMIC_INT",    snip("TYPE.AGGREGATE.ATOMIC_INT",    "_Atomic int x;"));
        m.put("TYPE.AGGREGATE.ENUM_CLASS",    snip("TYPE.AGGREGATE.ENUM_CLASS",    "enum class E { A, B };"));
        m.put("TYPE.AGGREGATE.FUNC_PTR",      snip("TYPE.AGGREGATE.FUNC_PTR",      "int (*f)(int) = nullptr;"));

        // -- EXPR.LITERAL -------------------------------------------------------
        m.put("EXPR.LITERAL.INT",     snip("EXPR.LITERAL.INT",     "int i = 42;"));
        m.put("EXPR.LITERAL.HEX",     snip("EXPR.LITERAL.HEX",     "int i = 0xCAFE;"));
        m.put("EXPR.LITERAL.OCT",     snip("EXPR.LITERAL.OCT",     "int i = 0755;"));
        m.put("EXPR.LITERAL.FLOAT",   snip("EXPR.LITERAL.FLOAT",   "double d = 3.14;"));
        m.put("EXPR.LITERAL.CHAR",    snip("EXPR.LITERAL.CHAR",    "char c = 'x';"));
        m.put("EXPR.LITERAL.STRING",  snip("EXPR.LITERAL.STRING",  "const char* s = \"hi\";"));
        m.put("EXPR.LITERAL.TRUE",    snip("EXPR.LITERAL.TRUE",    "bool b = true;"));
        m.put("EXPR.LITERAL.FALSE",   snip("EXPR.LITERAL.FALSE",   "bool b = false;"));
        m.put("EXPR.LITERAL.NULLPTR", snip("EXPR.LITERAL.NULLPTR", "int* p = nullptr;"));

        // -- EXPR.BINARY --------------------------------------------------------
        m.put("EXPR.BINARY.ADD",    snip("EXPR.BINARY.ADD",    "int x = a + b;"));
        m.put("EXPR.BINARY.SUB",    snip("EXPR.BINARY.SUB",    "int x = a - b;"));
        m.put("EXPR.BINARY.MUL",    snip("EXPR.BINARY.MUL",    "int x = a * b;"));
        m.put("EXPR.BINARY.DIV",    snip("EXPR.BINARY.DIV",    "int x = a / b;"));
        m.put("EXPR.BINARY.MOD",    snip("EXPR.BINARY.MOD",    "int x = a % b;"));
        m.put("EXPR.BINARY.SHL",    snip("EXPR.BINARY.SHL",    "int x = a << b;"));
        m.put("EXPR.BINARY.SHR",    snip("EXPR.BINARY.SHR",    "int x = a >> b;"));
        m.put("EXPR.BINARY.BITAND", snip("EXPR.BINARY.BITAND", "int x = a & b;"));
        m.put("EXPR.BINARY.BITOR",  snip("EXPR.BINARY.BITOR",  "int x = a | b;"));
        m.put("EXPR.BINARY.BITXOR", snip("EXPR.BINARY.BITXOR", "int x = a ^ b;"));
        m.put("EXPR.BINARY.LAND",   snip("EXPR.BINARY.LAND",   "bool x = a && b;"));
        m.put("EXPR.BINARY.LOR",    snip("EXPR.BINARY.LOR",    "bool x = a || b;"));
        m.put("EXPR.BINARY.EQ",     snip("EXPR.BINARY.EQ",     "bool x = a == b;"));
        m.put("EXPR.BINARY.NE",     snip("EXPR.BINARY.NE",     "bool x = a != b;"));
        m.put("EXPR.BINARY.LT",     snip("EXPR.BINARY.LT",     "bool x = a < b;"));
        m.put("EXPR.BINARY.LE",     snip("EXPR.BINARY.LE",     "bool x = a <= b;"));
        m.put("EXPR.BINARY.GT",     snip("EXPR.BINARY.GT",     "bool x = a > b;"));
        m.put("EXPR.BINARY.GE",     snip("EXPR.BINARY.GE",     "bool x = a >= b;"));
        m.put("EXPR.BINARY.ASSIGN", snip("EXPR.BINARY.ASSIGN", "int x; x = 5;"));
        m.put("EXPR.BINARY.PLUS_ASSIGN",snip("EXPR.BINARY.PLUS_ASSIGN","int x = 1; x += 2;"));
        m.put("EXPR.BINARY.COMMA",   snip("EXPR.BINARY.COMMA",   "int x = (a, b);"));

        // -- EXPR.UNARY ---------------------------------------------------------
        m.put("EXPR.UNARY.PLUS",     snip("EXPR.UNARY.PLUS",     "int x = +a;"));
        m.put("EXPR.UNARY.MINUS",    snip("EXPR.UNARY.MINUS",    "int x = -a;"));
        m.put("EXPR.UNARY.NOT",      snip("EXPR.UNARY.NOT",      "bool x = !a;"));
        m.put("EXPR.UNARY.BITNOT",   snip("EXPR.UNARY.BITNOT",   "int x = ~a;"));
        m.put("EXPR.UNARY.PRE_INC",  snip("EXPR.UNARY.PRE_INC",  "++a;"));
        m.put("EXPR.UNARY.POST_INC", snip("EXPR.UNARY.POST_INC", "a++;"));
        m.put("EXPR.UNARY.PRE_DEC",  snip("EXPR.UNARY.PRE_DEC",  "--a;"));
        m.put("EXPR.UNARY.DEREF",    snip("EXPR.UNARY.DEREF",    "int* p = nullptr; int x = *p;"));
        m.put("EXPR.UNARY.ADDR",     snip("EXPR.UNARY.ADDR",     "int x = 1; int* p = &x;"));
        m.put("EXPR.UNARY.SIZEOF_INT",snip("EXPR.UNARY.SIZEOF_INT","size_t s = sizeof(int);"));

        // -- EXPR.CAST ---------------------------------------------------------
        m.put("EXPR.CAST.CSTYLE",   snip("EXPR.CAST.CSTYLE",   "int x = (int)3.14;"));
        m.put("EXPR.CAST.STATIC",   snip("EXPR.CAST.STATIC",   "int x = static_cast<int>(3.14);"));
        m.put("EXPR.CAST.IMPLICIT", snip("EXPR.CAST.IMPLICIT", "double d = 5;"));
        m.put("EXPR.CAST.I2F",      snip("EXPR.CAST.I2F",      "float f = (float)1;"));

        // -- EXPR.MEMORY -------------------------------------------------------
        m.put("EXPR.MEMORY.LOAD_PTR",   snip("EXPR.MEMORY.LOAD_PTR",   "int* p = nullptr; int x = *p;"));
        m.put("EXPR.MEMORY.STORE_PTR",  snip("EXPR.MEMORY.STORE_PTR",  "int* p = nullptr; *p = 5;"));
        m.put("EXPR.MEMORY.LOAD_ARRAY", snip("EXPR.MEMORY.LOAD_ARRAY", "int a[3]; int x = a[1];"));
        m.put("EXPR.MEMORY.STORE_ARRAY",snip("EXPR.MEMORY.STORE_ARRAY","int a[3]; a[1] = 5;"));
        m.put("EXPR.MEMORY.LOAD_FIELD", snip("EXPR.MEMORY.LOAD_FIELD", "struct S { int x; }; S s; int y = s.x;"));
        m.put("EXPR.MEMORY.STORE_FIELD",snip("EXPR.MEMORY.STORE_FIELD","struct S { int x; }; S s; s.x = 5;"));
        m.put("EXPR.MEMORY.LOAD_PFIELD",snip("EXPR.MEMORY.LOAD_PFIELD","struct S { int x; }; S* p; int y = p->x;"));
        m.put("EXPR.MEMORY.STORE_PFIELD",snip("EXPR.MEMORY.STORE_PFIELD","struct S { int x; }; S* p; p->x = 5;"));
        m.put("EXPR.MEMORY.PTR_ADD",    snip("EXPR.MEMORY.PTR_ADD",    "int a[5]; int* p = a + 2;"));

        // -- EXPR.CALL ----------------------------------------------------------
        m.put("EXPR.CALL.SIMPLE",   snip("EXPR.CALL.SIMPLE",   "int x = f(1, 2);"));
        m.put("EXPR.CALL.NOARGS",   snip("EXPR.CALL.NOARGS",   "f();"));
        m.put("EXPR.CALL.VOID",     snip("EXPR.CALL.VOID",     "f();"));
        m.put("EXPR.CALL.INDIRECT", snip("EXPR.CALL.INDIRECT", "int (*fp)(int) = nullptr; fp(1);"));
        m.put("EXPR.CALL.METHOD",   snip("EXPR.CALL.METHOD",   "struct S { void m(); }; S s; s.m();"));
        m.put("EXPR.CALL.PMETHOD",  snip("EXPR.CALL.PMETHOD",  "struct S { void m(); }; S* p; p->m();"));

        // -- EXPR.SPECIAL -------------------------------------------------------
        m.put("EXPR.SPECIAL.TERNARY", snip("EXPR.SPECIAL.TERNARY", "int x = c ? a : b;"));
        m.put("EXPR.SPECIAL.INITLIST",snip("EXPR.SPECIAL.INITLIST","int a[] = {1, 2, 3};"));
        m.put("EXPR.SPECIAL.DESIGNATED_INIT",snip("EXPR.SPECIAL.DESIGNATED_INIT","struct S { int x; int y; }; S s = {1, 2};"));
        m.put("EXPR.SPECIAL.LAMBDA", snip("EXPR.SPECIAL.LAMBDA", "auto f = [](int x){ return x+1; }; f(1);"));
        m.put("EXPR.SPECIAL.FOLD",   snip("EXPR.SPECIAL.FOLD",   ""));
        m.put("EXPR.SPECIAL.PACK",   snip("EXPR.SPECIAL.PACK",   ""));
        m.put("EXPR.SPECIAL.THROW",  snip("EXPR.SPECIAL.THROW",  "throw 1;"));
        m.put("EXPR.SPECIAL.RETHROW",snip("EXPR.SPECIAL.RETHROW","try { throw 1; } catch (...) { throw; }"));

        // -- DECL.VAR -----------------------------------------------------------
        m.put("DECL.VAR.LOCAL",        snip("DECL.VAR.LOCAL",        "int x = 1;"));
        m.put("DECL.VAR.LOCAL_ARRAY",  snip("DECL.VAR.LOCAL_ARRAY",  "int a[5];"));
        m.put("DECL.VAR.LOCAL_STRUCT", snip("DECL.VAR.LOCAL_STRUCT", "struct S{int x;}; S s;"));
        m.put("DECL.VAR.STATIC_LOCAL", snip("DECL.VAR.STATIC_LOCAL", ""));
        m.put("DECL.VAR.STATIC_GLOBAL",snip("DECL.VAR.STATIC_GLOBAL","static int g = 1;"));
        m.put("DECL.VAR.EXTERN",       snip("DECL.VAR.EXTERN",       "extern int g;"));
        m.put("DECL.VAR.GLOBAL_INIT",  snip("DECL.VAR.GLOBAL_INIT",  "int g = 42;"));
        m.put("DECL.VAR.GLOBAL_NO_INIT",snip("DECL.VAR.GLOBAL_NO_INIT","int g;"));
        m.put("DECL.VAR.THREAD_LOCAL", snip("DECL.VAR.THREAD_LOCAL", ""));
        m.put("DECL.VAR.VOLATILE",     snip("DECL.VAR.VOLATILE",     "volatile int v = 0;"));
        m.put("DECL.VAR.CONST",        snip("DECL.VAR.CONST",        "const int c = 1;"));
        m.put("DECL.VAR.MULTI_DECL",   snip("DECL.VAR.MULTI_DECL",   "int a, b, c;"));

        // -- DECL.FN ------------------------------------------------------------
        m.put("DECL.FN.SIMPLE",        snip("DECL.FN.SIMPLE",        "return x+1;"));
        m.put("DECL.FN.RECURSIVE",     snip("DECL.FN.RECURSIVE",     "return n<2 ? 1 : n*1;"));
        m.put("DECL.FN.REC_VARARGS",   snip("DECL.FN.REC_VARARGS",   "int printf(const char*, ...);"));
        m.put("DECL.FN.INLINE",        snip("DECL.FN.INLINE",        "return 0;"));
        m.put("DECL.FN.STATIC",       snip("DECL.FN.STATIC",       "return 0;"));
        m.put("DECL.FN.EXTERN_C",      snip("DECL.FN.EXTERN_C",      "return 0;"));
        m.put("DECL.FN.MANGLED",       snip("DECL.FN.MANGLED",       "return;"));
        m.put("DECL.FN.VIRTUAL",       snip("DECL.FN.VIRTUAL",       "return;"));
        m.put("DECL.FN.PURE_VIRTUAL",  snip("DECL.FN.PURE_VIRTUAL",  ""));
        m.put("DECL.FN.CONST",        snip("DECL.FN.CONST",        "return 0;"));
        m.put("DECL.FN.DELETE",       snip("DECL.FN.DELETE",       ""));
        m.put("DECL.FN.DEFAULT",      snip("DECL.FN.DEFAULT",      ""));
        m.put("DECL.FN.OVERLOAD",     snip("DECL.FN.OVERLOAD",     "return 0;"));
        m.put("DECL.FN.OPERATOR",     snip("DECL.FN.OPERATOR",     ""));
        m.put("DECL.FN.CTOR",         snip("DECL.FN.CTOR",         ""));
        m.put("DECL.FN.DTOR",         snip("DECL.FN.DTOR",         ""));
        m.put("DECL.FN.MOVE_CTOR",    snip("DECL.FN.MOVE_CTOR",    ""));
        m.put("DECL.FN.MAIN",         snip("DECL.FN.MAIN",         "return 0;"));

        // -- DECL.TYPE -----------------------------------------------------------
        m.put("DECL.TYPE.STRUCT_DEF",  snip("DECL.TYPE.STRUCT_DEF",  "struct S { int x; };"));
        m.put("DECL.TYPE.UNION_DEF",   snip("DECL.TYPE.UNION_DEF",   "union U { int i; float f; };"));
        m.put("DECL.TYPE.ENUM_DEF",    snip("DECL.TYPE.ENUM_DEF",    "enum E { A=1, B };"));
        m.put("DECL.TYPE.ENUM_CLASS_DEF",snip("DECL.TYPE.ENUM_CLASS_DEF","enum class E : char { A };"));
        m.put("DECL.TYPE.CLASS_DEF",   snip("DECL.TYPE.CLASS_DEF",   "class C { public: int x; };"));
        m.put("DECL.TYPE.TYPEDEF",     snip("DECL.TYPE.TYPEDEF",     "typedef int I32;"));
        m.put("DECL.TYPE.USING_ALIAS", snip("DECL.TYPE.USING_ALIAS", "using I32 = int;"));
        m.put("DECL.TYPE.FORWARD_DECL",snip("DECL.TYPE.FORWARD_DECL","struct S;"));

        // -- DECL.NAMESPACE ------------------------------------------------------
        m.put("DECL.NAMESPACE.PLAIN",       snip("DECL.NAMESPACE.PLAIN",       ""));
        m.put("DECL.NAMESPACE.NESTED",      snip("DECL.NAMESPACE.NESTED",      ""));
        m.put("DECL.NAMESPACE.USING",       snip("DECL.NAMESPACE.USING",       ""));
        m.put("DECL.NAMESPACE.USING_DECL",  snip("DECL.NAMESPACE.USING_DECL",  ""));
        m.put("DECL.NAMESPACE.NAMESPACE_ALIAS",snip("DECL.NAMESPACE.NAMESPACE_ALIAS",""));

        // -- DECL.TEMPLATE -------------------------------------------------------
        m.put("DECL.TEMPLATE.FUNCTION",       snip("DECL.TEMPLATE.FUNCTION",       "return x;"));
        m.put("DECL.TEMPLATE.CLASS",          snip("DECL.TEMPLATE.CLASS",          ""));
        m.put("DECL.TEMPLATE.SPECIALIZATION", snip("DECL.TEMPLATE.SPECIALIZATION", "return 0;"));
        m.put("DECL.TEMPLATE.INSTANTIATION",  snip("DECL.TEMPLATE.INSTANTIATION",  ""));

        // -- DECL.OTHER ----------------------------------------------------------
        m.put("DECL.STATIC_ASSERT", snip("DECL.STATIC_ASSERT", ""));
        m.put("DECL.USING",         snip("DECL.USING",         ""));

        // -- STMT ---------------------------------------------------------------
        m.put("STMT.NULL",          snip("STMT.NULL",          ";"));
        m.put("STMT.COMPOUND",      snip("STMT.COMPOUND",      "{ int x = 1; }"));
        m.put("STMT.EXPR",          snip("STMT.EXPR",          "f();"));
        m.put("STMT.DECL",          snip("STMT.DECL",          "int x = 1;"));
        m.put("STMT.IF",            snip("STMT.IF",            "if (c) a; else b;"));
        m.put("STMT.IF_NO_ELSE",    snip("STMT.IF_NO_ELSE",    "if (c) a;"));
        m.put("STMT.WHILE",         snip("STMT.WHILE",         "while (c) b;"));
        m.put("STMT.DO",            snip("STMT.DO",            "do b; while(c);"));
        m.put("STMT.FOR",           snip("STMT.FOR",           "for (int i=0; i<10; ++i) b;"));
        m.put("STMT.FOR_RANGE",     snip("STMT.FOR_RANGE",     "int v[3]; for (int x : v) use(x);"));
        m.put("STMT.SWITCH_FALLTHROUGH",snip("STMT.SWITCH_FALLTHROUGH","int k=0; switch (k) { case 1: a; case 2: b; }"));
        m.put("STMT.SWITCH_BREAK",     snip("STMT.SWITCH_BREAK",  "int k=0; switch (k) { case 1: a; break; default: b; }"));
        m.put("STMT.SWITCH_DEFAULT",   snip("STMT.SWITCH_DEFAULT","int k=0; switch (k) { default: a; }"));
        m.put("STMT.SWITCH_EMPTY",     snip("STMT.SWITCH_EMPTY",  "int k=0; switch (k) { }"));
        m.put("STMT.BREAK",         snip("STMT.BREAK",         "int i=0; while(i<5){ if(i==3)break; ++i; }"));
        m.put("STMT.CONTINUE",      snip("STMT.CONTINUE",      "int i=0; while(i<5){ if(i==3)continue; ++i; }"));
        m.put("STMT.RETURN",        snip("STMT.RETURN",        "return 42;"));
        m.put("STMT.RETURN_VOID",   snip("STMT.RETURN_VOID",   "return;"));
        m.put("STMT.GOTO",          snip("STMT.GOTO",          "goto L;"));
        m.put("STMT.LABEL",         snip("STMT.LABEL",         "L: int x = 1;"));
        m.put("STMT.IF_NESTED",     snip("STMT.IF_NESTED",     "if (a) if (b) c;"));
        m.put("STMT.WHILE_NESTED",  snip("STMT.WHILE_NESTED",  "while (a) while (b) ;"));
        m.put("STMT.NESTED_LABEL",  snip("STMT.NESTED_LABEL",  "L: while(c) { goto L; }"));

        // -- EXC ----------------------------------------------------------------
        m.put("EXC.TRY_CATCH",       snip("EXC.TRY_CATCH",       "try { f(); } catch (int) { g(); }"));
        m.put("EXC.TRY_CATCH_ALL",   snip("EXC.TRY_CATCH_ALL",   "try { f(); } catch (...) { g(); }"));
        m.put("EXC.MULTI_CATCH",     snip("EXC.MULTI_CATCH",     "try { f(); } catch (int) {} catch (char) {}"));
        m.put("EXC.NESTED_TRY",      snip("EXC.NESTED_TRY",      "try { try { f(); } catch(...) {} } catch(...) {}"));
        m.put("EXC.THROW",           snip("EXC.THROW",           "throw 1;"));
        m.put("EXC.RETHROW",         snip("EXC.RETHROW",         "try {} catch(...) { throw; }"));
        m.put("EXC.NOEXCEPT_THROW",  snip("EXC.NOEXCEPT_THROW",  "throw 1;"));
        m.put("EXC.CTOR_THROW",      snip("EXC.CTOR_THROW",      ""));
        m.put("EXC.DTOR_THROW",      snip("EXC.DTOR_THROW",      ""));

        // -- MEM ----------------------------------------------------------------
        m.put("MEM.ALLOCA_INT",    snip("MEM.ALLOCA_INT",    "int x;"));
        m.put("MEM.ALLOCA_ARR",    snip("MEM.ALLOCA_ARR",    "int a[10];"));
        m.put("MEM.ALLOCA_STRUCT", snip("MEM.ALLOCA_STRUCT", "struct S{int x;}; S s;"));
        m.put("MEM.STACK_PROMOTE", snip("MEM.STACK_PROMOTE", "int x = 1; use(x);"));
        m.put("MEM.MEMSET",        snip("MEM.MEMSET",        "int buf[10] = {0}; (void)buf;"));
        m.put("MEM.MEMCPY",        snip("MEM.MEMCPY",        "int a[3], b[3]; (void)a; (void)b;"));
        m.put("MEM.STACK_VS_HEAP", snip("MEM.STACK_VS_HEAP", "int* p = new int(7);"));

        // -- ATOM ---------------------------------------------------------------
        m.put("ATOM.LOAD",         snip("ATOM.LOAD",         "_Atomic int x = 0; int y = __atomic_load_n(&x, __ATOMIC_SEQ_CST);"));
        m.put("ATOM.STORE",        snip("ATOM.STORE",        "_Atomic int x = 0; __atomic_store_n(&x, 1, __ATOMIC_SEQ_CST);"));
        m.put("ATOM.FETCH_ADD",    snip("ATOM.FETCH_ADD",    "_Atomic int x = 0; __atomic_fetch_add(&x, 1, __ATOMIC_SEQ_CST);"));
        m.put("ATOM.FETCH_SUB",    snip("ATOM.FETCH_SUB",    "_Atomic int x = 0; __atomic_fetch_sub(&x, 1, __ATOMIC_SEQ_CST);"));
        m.put("ATOM.CAS",          snip("ATOM.CAS",          "_Atomic int x = 0; int e = 1; __atomic_compare_exchange_n(&x, &e, 2, 0, 0, 0);"));
        m.put("ATOM.FENCE",        snip("ATOM.FENCE",        "__atomic_thread_fence(__ATOMIC_SEQ_CST);"));
        m.put("ATOM.CPP_ATOMIC",   snip("ATOM.CPP_ATOMIC",   ""));

        // -- VAR (Variadic) ------------------------------------------------------
        m.put("VAR.PRINTF",         snip("VAR.PRINTF",         "int x = 0; printf(\"%d\\n\", x);"));
        m.put("VAR.SCANF",          snip("VAR.SCANF",          "int x = 0; scanf(\"%d\", &x);"));
        m.put("VAR.VA_START",       snip("VAR.VA_START",       "va_list ap; (void)ap;"));
        m.put("VAR.VA_ARG",         snip("VAR.VA_ARG",         "va_list ap; int x = va_arg(ap, int); (void)x;"));
        m.put("VAR.VA_END",         snip("VAR.VA_END",         "va_list ap; va_end(ap);"));
        m.put("VAR.BUILTIN_EXPECT", snip("VAR.BUILTIN_EXPECT", "if (__builtin_expect(c, 1)) a;"));
        m.put("VAR.BUILTIN_TRAP",   snip("VAR.BUILTIN_TRAP",   "__builtin_trap();"));
        m.put("VAR.BUILTIN_PREFETCH",snip("VAR.BUILTIN_PREFETCH","int a[4]; __builtin_prefetch(a);"));

        // -- FUN ----------------------------------------------------------------
        m.put("FUN.EXTERN_GLOBAL",   snip("FUN.EXTERN_GLOBAL",   "extern int g; (void)g;"));
        m.put("FUN.STATIC_LOCAL_VAR",snip("FUN.STATIC_LOCAL_VAR",""));
        m.put("FUN.INLINE",          snip("FUN.INLINE",          "return 0;"));
        m.put("FUN.CONSTRUCTOR",     snip("FUN.CONSTRUCTOR",     "return;"));
        m.put("FUN.DESTRUCTOR",      snip("FUN.DESTRUCTOR",      "return;"));
        m.put("FUN.PURE",            snip("FUN.PURE",            "return x;"));
        m.put("FUN.CONST",           snip("FUN.CONST",           "return x;"));
        m.put("FUN.NORETURN",        snip("FUN.NORETURN",        "return;"));
        m.put("FUN.WEAK",            snip("FUN.WEAK",            "return 0;"));

        // -- PROG ----------------------------------------------------------------
        m.put("PROG.FIBONACCI",    snip("PROG.FIBONACCI",    "return n<2 ? 1 : n*1;"));
        m.put("PROG.QUICKSORT",    snip("PROG.QUICKSORT",    ""));
        m.put("PROG.LINKED_LIST",  snip("PROG.LINKED_LIST",  ""));
        m.put("PROG.SHAPE_HIER",   snip("PROG.SHAPE_HIER",   ""));
        m.put("PROG.THREAD_POOL",  snip("PROG.THREAD_POOL",  ""));
        m.put("PROG.EXCEPTION_BANK",snip("PROG.EXCEPTION_BANK",""));
        m.put("PROG.MOVE_SEMANTICS",snip("PROG.MOVE_SEMANTICS",""));
        m.put("PROG.TEMPLATE_MATH",snip("PROG.TEMPLATE_MATH",""));
        m.put("PROG.LAMBDA_SORT",  snip("PROG.LAMBDA_SORT",  ""));
        m.put("PROG.CORO_GENERATOR",snip("PROG.CORO_GENERATOR",""));

        return Collections.unmodifiableMap(m);
    }

    /** Build a snippet with a stable id + raw source string. */
    private static Snippet snip(String id, String source) {
        return new Snippet(id, source);
    }
}