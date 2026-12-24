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
package io.github.maijunsec.fathom.cdtast;

import java.util.ArrayList;
import java.util.List;

/**
 * A grab bag of C++ snippets for {@link AstNodeDumper}. Each snippet
 * targets a specific {@code IAST*} family, so the resulting catalog
 * tells you which concrete node class is produced by which snippet.
 *
 * <p>Snippets are intentionally tiny &mdash; just enough for the parser
 * to emit a representative node from that family &mdash; and they share
 * a common {@code __cplusplus=201703L} environment, so C++17 syntax is
 * accepted.</p>
 */
public final class Snippets {

    private Snippets() {
    }

    /**
     * Concatenate all snippets into a single C++ source string, plus a
     * parallel list describing which snippet each line belongs to.
     */
    public static AstSnippet.Indexed buildAll() {
        List<AstSnippet> all = new ArrayList<>();
        all.addAll(declarations());
        all.addAll(declSpecifiers());
        all.addAll(declarators());
        all.addAll(statements());
        all.addAll(expressions());
        all.addAll(initializers());
        all.addAll(preprocessor());
        all.addAll(templateAndNamespaces());
        all.addAll(extras());

        StringBuilder sb = new StringBuilder();
        sb.append("// Auto-generated snippet catalog for cdt-ast-nodes-demo.\n");
        sb.append("// Each block exercises a different AST node family.\n\n");
        List<AstSnippet> lines = new ArrayList<>();
        for (AstSnippet s : all) {
            lines.add(s);
            sb.append("// --- ").append(s.family()).append(" :: ")
              .append(s.label()).append(" ---\n");
            sb.append(s.source());
            if (!s.source().endsWith("\n")) {
                sb.append('\n');
            }
            sb.append('\n');
        }
        return new AstSnippet.Indexed(sb.toString(), lines);
    }

    // ---------------------------------------------------------------------
    // Declarations: IASTSimpleDeclaration, IASTFunctionDefinition,
    //       ICPPASTNamespaceDefinition, ICPPASTTemplateDeclaration,
    //       ICPPASTUsingDirective, ICPPASTUsingDeclaration,
    //       ICPPASTStaticAssertionDeclaration, ICPPASTVisibilityLabel
    // ---------------------------------------------------------------------
    private static List<AstSnippet> declarations() {
        List<AstSnippet> r = new ArrayList<>();
        r.add(new AstSnippet("Declaration", "simple-variable",
                "int counter = 0;\n"
              + "static const char* kName = \"hello\";\n"));
        r.add(new AstSnippet("Declaration", "function-definition",
                "int add(int a, int b) {\n"
              + "    return a + b;\n"
              + "}\n"));
        r.add(new AstSnippet("Declaration", "namespace-definition",
                "namespace utils {\n"
              + "    inline int square(int x) { return x * x; }\n"
              + "}\n"));
        r.add(new AstSnippet("Declaration", "using-directive",
                "using namespace utils;\n"));
        r.add(new AstSnippet("Declaration", "using-declaration",
                "using utils::square;\n"));
        r.add(new AstSnippet("Declaration", "static-assert",
                "static_assert(sizeof(void*) >= 4, \"need 32-bit+\");\n"));
        r.add(new AstSnippet("Declaration", "class-with-visibility",
                "struct Widget {\n"
              + "public:\n"
              + "    int value;\n"
              + "private:\n"
              + "    int secret;\n"
              + "};\n"));
        return r;
    }

    // ---------------------------------------------------------------------
    // Decl specifiers
    // ---------------------------------------------------------------------
    private static List<AstSnippet> declSpecifiers() {
        List<AstSnippet> r = new ArrayList<>();
        r.add(new AstSnippet("DeclSpecifier", "simple-int",
                "int x;\n"));
        r.add(new AstSnippet("DeclSpecifier", "simple-long-double",
                "long double pi = 3.14L;\n"));
        r.add(new AstSnippet("DeclSpecifier", "composite-class",
                "class Box { int w, h; };\n"));
        r.add(new AstSnippet("DeclSpecifier", "composite-struct",
                "struct Pair { int a; int b; };\n"));
        r.add(new AstSnippet("DeclSpecifier", "composite-union",
                "union Number { int i; float f; };\n"));
        r.add(new AstSnippet("DeclSpecifier", "elaborated-class",
                "class Box;     // forward declaration\n"));
        r.add(new AstSnippet("DeclSpecifier", "enumeration",
                "enum Color { RED, GREEN, BLUE };\n"));
        r.add(new AstSnippet("DeclSpecifier", "enum-class",
                "enum class Direction : int { North, South, East, West };\n"));
        r.add(new AstSnippet("DeclSpecifier", "named-type",
                "std::size_t length;\n"));
        r.add(new AstSnippet("DeclSpecifier", "decltype-auto",
                "decltype(pi) copy_of_pi = pi;\n"));
        return r;
    }

    // ---------------------------------------------------------------------
    // Declarators
    // ---------------------------------------------------------------------
    private static List<AstSnippet> declarators() {
        List<AstSnippet> r = new ArrayList<>();
        r.add(new AstSnippet("Declarator", "standard-function",
                "int mul(int a, int b);\n"));
        r.add(new AstSnippet("Declarator", "array",
                "int matrix[3][3];\n"));
        r.add(new AstSnippet("Declarator", "pointer-and-reference",
                "int* pi;\n"
              + "int& ri = *pi;\n"
              + "int&& rri = std::move(ri);\n"));
        r.add(new AstSnippet("Declarator", "pointer-to-member",
                "int Widget::* memberPtr;\n"));
        r.add(new AstSnippet("Declarator", "virt-specifiers",
                "class Base { virtual void f() final; };\n"));
        return r;
    }

    // ---------------------------------------------------------------------
    // Statements
    // ---------------------------------------------------------------------
    private static List<AstSnippet> statements() {
        List<AstSnippet> r = new ArrayList<>();
        r.add(new AstSnippet("Statement", "compound",
                "void blockDemo() {\n"
              + "    int x = 1;\n"
              + "    { int y = 2; x += y; }\n"
              + "}\n"));
        r.add(new AstSnippet("Statement", "expression",
                "void exprStmtDemo() { (void)0; }\n"));
        r.add(new AstSnippet("Statement", "if",
                "void ifDemo(int n) {\n"
              + "    if (n > 0) { return; }\n"
              + "    else if (n == 0) { return; }\n"
              + "    else { return; }\n"
              + "}\n"));
        r.add(new AstSnippet("Statement", "switch-case-default",
                "int sw(int k) {\n"
              + "    switch (k) {\n"
              + "        case 1: return 10;\n"
              + "        case 2: return 20;\n"
              + "        default: return 0;\n"
              + "    }\n"
              + "}\n"));
        r.add(new AstSnippet("Statement", "for-while-do",
                "void loops() {\n"
              + "    for (int i = 0; i < 3; ++i) { }\n"
              + "    int j = 0; while (j < 3) { ++j; }\n"
              + "    int k = 0; do { ++k; } while (k < 3);\n"
              + "}\n"));
        r.add(new AstSnippet("Statement", "range-based-for",
                "void rFor(const std::vector<int>& v) {\n"
              + "    for (int x : v) { (void)x; }\n"
              + "}\n"));
        r.add(new AstSnippet("Statement", "return-break-continue",
                "void jumps() {\n"
              + "    for (;;) { if (true) break; else continue; }\n"
              + "    return;\n"
              + "}\n"));
        r.add(new AstSnippet("Statement", "goto-label",
                "void gotoDemo() {\n"
              + "    goto end;\n"
              + "    end: return;\n"
              + "}\n"));
        r.add(new AstSnippet("Statement", "null-statement",
                "void empty() {\n"
              + "    ;\n"
              + "}\n"));
        r.add(new AstSnippet("Statement", "declaration-statement",
                "void declStmt() {\n"
              + "    int local = 5;\n"
              + "    (void)local;\n"
              + "}\n"));
        r.add(new AstSnippet("Statement", "try-catch",
                "void tryDemo() {\n"
              + "    try { throw 1; }\n"
              + "    catch (int) { }\n"
              + "    catch (...) { }\n"
              + "}\n"));
        return r;
    }

    // ---------------------------------------------------------------------
    // Expressions
    // ---------------------------------------------------------------------
    private static List<AstSnippet> expressions() {
        List<AstSnippet> r = new ArrayList<>();
        r.add(new AstSnippet("Expression", "literal",
                "void lit() { 1; 2.5; 'c'; \"hi\"; true; nullptr; }\n"));
        r.add(new AstSnippet("Expression", "id-and-qualified",
                "void ids() {\n"
              + "    int local;\n"
              + "    (void)local;\n"
              + "    (void)std::cout;\n"
              + "}\n"));
        r.add(new AstSnippet("Expression", "binary-unary-conditional",
                "int ops(int a, int b) {\n"
              + "    return (a + b) * (a - b) ? a : b;\n"
              + "}\n"));
        r.add(new AstSnippet("Expression", "cast-and-construct",
                "void castDemo() {\n"
              + "    double d = 3.14;\n"
              + "    int i = static_cast<int>(d);\n"
              + "    Widget w{};\n"
              + "}\n"));
        r.add(new AstSnippet("Expression", "call-field-subscript",
                "void calls(Widget& w, int* p, int a[]) {\n"
              + "    w.method();\n"
              + "    int x = a[0];\n"
              + "    (void)p;\n"
              + "}\n"));
        r.add(new AstSnippet("Expression", "new-delete",
                "void alloc() {\n"
              + "    int* p = new int(7);\n"
              + "    delete p;\n"
              + "}\n"));
        r.add(new AstSnippet("Expression", "lambda",
                "void lam() {\n"
              + "    auto inc = [](int x) { return x + 1; };\n"
              + "    auto capture = [&inc](int v) { return inc(v); };\n"
              + "    (void)capture(1);\n"
              + "}\n"));
        r.add(new AstSnippet("Expression", "fold-expression",
                "template<typename... Ts>\n"
              + "auto sum(Ts... ts) { return (ts + ... + 0); }\n"));
        r.add(new AstSnippet("Expression", "typeid-expression",
                "#include <typeinfo>\n"
              + "void ti(int x) { (void)typeid(x); }\n"));
        return r;
    }

    // ---------------------------------------------------------------------
    // Initializers
    // ---------------------------------------------------------------------
    private static List<AstSnippet> initializers() {
        List<AstSnippet> r = new ArrayList<>();
        r.add(new AstSnippet("Initializer", "equals",
                "int x = 5;\n"));
        r.add(new AstSnippet("Initializer", "braced-list",
                "int arr[] = {1, 2, 3};\n"));
        r.add(new AstSnippet("Initializer", "designated",
                "struct S { int a; int b; };\n"
              + "S s = { .a = 1, .b = 2 };\n"));
        return r;
    }

    // ---------------------------------------------------------------------
    // Preprocessor
    // ---------------------------------------------------------------------
    private static List<AstSnippet> preprocessor() {
        List<AstSnippet> r = new ArrayList<>();
        r.add(new AstSnippet("Preprocessor", "include-and-define",
                "#include <stdio.h>\n"
              + "#define MAX 100\n"
              + "#define MIN(a,b) ((a)<(b)?(a):(b))\n"));
        r.add(new AstSnippet("Preprocessor", "ifdef-undef",
                "#ifdef MAX\n"
              + "#undef MAX\n"
              + "#endif\n"));
        r.add(new AstSnippet("Preprocessor", "if-elif-else",
                "#if MAX > 50\n"
              + "#elif MAX > 10\n"
              + "#else\n"
              + "#endif\n"));
        r.add(new AstSnippet("Preprocessor", "error-and-pragma",
                "#pragma once\n"
              + "#ifndef GUARD\n"
              + "#define GUARD\n"
              + "#endif\n"));
        return r;
    }

    // ---------------------------------------------------------------------
    // Template / namespace / alias / friends
    // ---------------------------------------------------------------------
    private static List<AstSnippet> templateAndNamespaces() {
        List<AstSnippet> r = new ArrayList<>();
        r.add(new AstSnippet("Template", "function-template",
                "template<class T> T id(T x) { return x; }\n"));
        r.add(new AstSnippet("Template", "class-template",
                "template<class T> struct Holder { T value; };\n"));
        r.add(new AstSnippet("Template", "template-id",
                "Holder<int> h{42};\n"));
        r.add(new AstSnippet("Template", "explicit-instantiation",
                "template class Holder<double>;\n"));
        r.add(new AstSnippet("Namespace", "namespace-alias",
                "namespace u = utils;\n"));
        return r;
    }

    // ---------------------------------------------------------------------
    // Comments & misc
    // ---------------------------------------------------------------------
    private static List<AstSnippet> extras() {
        List<AstSnippet> r = new ArrayList<>();
        r.add(new AstSnippet("Comment", "line-and-block",
                "// line comment 1\n"
              + "/* block comment */\n"
              + "int z = 1; // trailing\n"));
        return r;
    }
}