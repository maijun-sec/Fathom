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
package io.github.maijunsec.fathom.style.checks;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static io.github.maijunsec.fathom.style.RuleTestSupport.count;
import static io.github.maijunsec.fathom.style.RuleTestSupport.parseC;
import static io.github.maijunsec.fathom.style.RuleTestSupport.run;

import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.style.ast.AstChecker;
import io.github.maijunsec.fathom.style.ast.AstParser;

/**
 * Tests for the declaration, type, namespace and initializer rules.
 *
 * <p>Every rule gets one positive case - a snippet the rule has to report -
 * and one negative case - a snippet it has to keep quiet about. The
 * negative case matters as much as the positive one: a rule that reports
 * every node of its kind would pass the positive case and fail here.</p>
 *
 * <p>The rules that look at the file a declaration comes from are parsed
 * with a file name, and the rules that are about C are parsed as C.</p>
 */
class DeclarationRulesTest {

    /** Parses a C++ snippet under a given file name. */
    private static IASTTranslationUnit parseAs(String source, String fileName) {
        return AstParser.parse(source, true, List.of(), fileName);
    }

    /** Runs one rule over a C++ snippet that is parsed under a file name. */
    private static int countIn(AstChecker rule, String source, String fileName) {
        return count(rule, parseAs(source, fileName));
    }

    /** Runs one rule over a C snippet. */
    private static int countC(AstChecker rule, String source) {
        return count(rule, parseC(source));
    }

    // ───────────────────────── finding identity ─────────────────────────

    @Test
    @DisplayName("a finding carries the rule id of the rule that produced it")
    void findingCarriesRuleId() {
        List<Finding> findings = run(new GlobalVariableChecker(), """
                int counter = 0;
                """);
        assertEquals(1, findings.size());
        assertEquals("global-variable", findings.get(0).ruleId());
    }

    // ───────────────────────── global-variable ─────────────────────────

    @Test
    @DisplayName("global-variable reports a mutable namespace scope variable")
    void globalVariable_flags() {
        assertEquals(1, count(new GlobalVariableChecker(), """
                int counter = 0;
                """));
    }

    @Test
    @DisplayName("global-variable keeps quiet for a const variable")
    void globalVariable_silent() {
        assertEquals(0, count(new GlobalVariableChecker(), """
                const int limit = 10;
                int value() { return limit; }
                """));
    }

    // ───────────────────────── global-function ─────────────────────────

    @Test
    @DisplayName("global-variable reports a static local variable")
    void globalVariable_flagsStaticLocal() {
        // A static local has static storage duration, so it is global
        // state that lives under a local name.
        assertEquals(1, count(new GlobalVariableChecker(), """
                void f() { static int counter = 0; (void)counter; }
                """));
    }

    @Test
    @DisplayName("global-variable keeps quiet for an ordinary local variable")
    void globalVariable_silentOnALocal() {
        // The same declaration at block scope has automatic storage
        // duration, so no other unit can reach it.
        assertEquals(0, count(new GlobalVariableChecker(), """
                void f() { int counter = 0; (void)counter; }
                """));
    }

    @Test
    @DisplayName("global-function reports a function at namespace scope")
    void globalFunction_flags() {
        assertEquals(1, count(new GlobalFunctionChecker(), """
                void compute() { }
                """));
    }

    @Test
    @DisplayName("global-function keeps quiet for a member function")
    void globalFunction_silent() {
        assertEquals(0, count(new GlobalFunctionChecker(), """
                class Widget {
                public:
                    void reset() { }
                };
                """));
    }

    // ───────────────────────── extern-c-in-implementation ─────────────────────────

    @Test
    @DisplayName("global-function reports a second function at namespace scope")
    void globalFunction_flagsAnotherFunction() {
        assertEquals(1, count(new GlobalFunctionChecker(), """
                int add(int a, int b) { return a + b; }
                """));
    }

    @Test
    @DisplayName("global-function keeps quiet for a function in a named namespace")
    void globalFunction_silentInANamedNamespace() {
        // A function in a named namespace is only reachable through that
        // namespace, so its name cannot collide with anything.
        assertEquals(0, count(new GlobalFunctionChecker(), """
                namespace lib { void compute() { } }
                """));
    }

    @Test
    @DisplayName("extern-c-in-implementation reports a function with external linkage in an implementation file")
    void externCInImplementation_flags() {
        // A function in the global namespace has external linkage, so the
        // header the callers include is where it belongs.
        assertEquals(1, countIn(new ExternCInImplementationChecker(), """
                int32_t external_helper() { return 1; }
                """, "impl.cpp"));
    }

    @Test
    @DisplayName("extern-c-in-implementation keeps quiet in a header")
    void externCInImplementation_silent() {
        // The same function in a header is where the clause wants it.
        assertEquals(0, countIn(new ExternCInImplementationChecker(), """
                int32_t external_helper() { return 1; }
                """, "api.hpp"));
    }

    @Test
    @DisplayName("extern-c-in-implementation reports an object with external linkage in an implementation file")
    void externCInImplementation_flagsAnObject() {
        // The same weakness in another shape: an object instead of a
        // function.
        assertEquals(1, countIn(new ExternCInImplementationChecker(), """
                int32_t shared_counter = 0;
                """, "impl.cpp"));
    }

    @Test
    @DisplayName("extern-c-in-implementation keeps quiet for a function in a named namespace")
    void externCInImplementation_silentInANamedNamespace() {
        // The name of the namespace is part of the name of the function,
        // so the function is not reached through the global namespace.
        assertEquals(0, countIn(new ExternCInImplementationChecker(), """
                namespace internal { int32_t helper() { return 2; } }
                """, "impl.cpp"));
    }

    // ───────────────────────── nested-class ─────────────────────────

    @Test
    @DisplayName("extern-c-in-implementation reports a linkage block in an implementation file")
    void externCInImplementation_flagsALinkageBlock() {
        // The linkage of the entities the block holds is fixed without any
        // header saying so.
        assertEquals(1, countIn(new ExternCInImplementationChecker(), """
                extern "C" {
                    void entry_point(void);
                }
                """, "impl.cpp"));
    }

    @Test
    @DisplayName("extern-c-in-implementation keeps quiet in a C header")
    void externCInImplementation_silentInACHeader() {
        assertEquals(0, countIn(new ExternCInImplementationChecker(), """
                extern "C" {
                    void entry_point(void);
                }
                """, "api.h"));
    }

    @Test
    @DisplayName("nested-class reports a class inside a class")
    void nestedClass_flags() {
        assertEquals(1, count(new NestedClassChecker(), """
                class Outer {
                public:
                    class Inner { };
                };
                """));
    }

    @Test
    @DisplayName("nested-class keeps quiet for a class at namespace scope")
    void nestedClass_silent() {
        assertEquals(0, count(new NestedClassChecker(), """
                class Widget { };
                """));
    }

    // ───────────────────────── anonymous-class ─────────────────────────

    @Test
    @DisplayName("nested-class reports a class inside a function")
    void nestedClass_flagsAClassInAFunction() {
        assertEquals(1, count(new NestedClassChecker(), """
                void f() { class Local { }; }
                """));
    }

    @Test
    @DisplayName("nested-class keeps quiet for a class inside a namespace")
    void nestedClass_silentInANamespace() {
        // A class in a namespace is still a name that can be spelled out
        // from outside, so it is not a nested class.
        assertEquals(0, count(new NestedClassChecker(), """
                namespace lib { class Widget { }; }
                """));
    }

    @Test
    @DisplayName("anonymous-class reports an unnamed struct")
    void anonymousClass_flags() {
        assertEquals(1, count(new AnonymousClassChecker(), """
                struct { int field; } holder;
                """));
    }

    @Test
    @DisplayName("anonymous-class keeps quiet for a named struct")
    void anonymousClass_silent() {
        assertEquals(0, count(new AnonymousClassChecker(), """
                struct Holder { int field; };
                """));
    }

    // ───────────────────────── typedef-redefinition ─────────────────────────

    @Test
    @DisplayName("anonymous-class reports an unnamed struct at block scope")
    void anonymousClass_flagsAnUnnamedStructInABlock() {
        assertEquals(1, count(new AnonymousClassChecker(), """
                void f() { struct { int field; } holder; (void)holder; }
                """));
    }

    @Test
    @DisplayName("anonymous-class keeps quiet for a named class")
    void anonymousClass_silentOnANamedClass() {
        assertEquals(0, count(new AnonymousClassChecker(), """
                class Widget { public: int field; };
                """));
    }

    @Test
    @DisplayName("typedef-redefinition reports the second typedef of a name")
    void typedefRedefinition_flags() {
        assertEquals(1, count(new TypedefRedefinitionChecker(), """
                typedef int Handle;
                typedef char Handle;
                """));
    }

    @Test
    @DisplayName("typedef-redefinition keeps quiet for distinct names")
    void typedefRedefinition_silent() {
        assertEquals(0, count(new TypedefRedefinitionChecker(), """
                typedef int Handle;
                typedef char Other;
                """));
    }

    // ───────────────────────── using-directive ─────────────────────────

    @Test
    @DisplayName("typedef-redefinition reports every later typedef of a name")
    void typedefRedefinition_flagsEveryLaterTypedef() {
        // The rule reports the second and every later declaration of the
        // name, so a third typedef adds a second finding.
        assertEquals(2, count(new TypedefRedefinitionChecker(), """
                typedef int Handle;
                typedef char Handle;
                typedef long Handle;
                """));
    }

    @Test
    @DisplayName("typedef-redefinition keeps quiet for a use of the typedef name")
    void typedefRedefinition_silentOnAUseOfTheName() {
        // A declaration that uses the name is not a second typedef.
        assertEquals(0, count(new TypedefRedefinitionChecker(), """
                typedef int Handle;
                Handle value = 0;
                """));
    }

    @Test
    @DisplayName("using-directive reports a using-directive at namespace scope")
    void usingDirective_flags() {
        assertEquals(1, count(new UsingDirectiveChecker(), """
                namespace lib { }
                using namespace lib;
                """));
    }

    @Test
    @DisplayName("using-directive keeps quiet inside a function body")
    void usingDirective_silent() {
        assertEquals(0, count(new UsingDirectiveChecker(), """
                namespace lib { }
                void f() { using namespace lib; }
                """));
    }

    // ───────────────────────── anonymous-namespace ─────────────────────────

    @Test
    @DisplayName("using-directive reports a second using-directive at namespace scope")
    void usingDirective_flagsAnotherUsingDirective() {
        assertEquals(1, count(new UsingDirectiveChecker(), """
                namespace other { }
                using namespace other;
                """));
    }

    @Test
    @DisplayName("using-directive keeps quiet for a using-declaration at namespace scope")
    void usingDirective_silentOnAUsingDeclaration() {
        // A using-declaration names one entity, so it does not make the
        // names of a namespace visible.
        assertEquals(0, count(new UsingDirectiveChecker(), """
                using std::vector;
                """));
    }

    @Test
    @DisplayName("anonymous-namespace reports an unnamed namespace")
    void anonymousNamespace_flags() {
        assertEquals(1, count(new AnonymousNamespaceChecker(), """
                namespace { int hidden; }
                """));
    }

    @Test
    @DisplayName("anonymous-namespace keeps quiet for a named namespace")
    void anonymousNamespace_silent() {
        assertEquals(0, count(new AnonymousNamespaceChecker(), """
                namespace lib { int visible; }
                """));
    }

    // ───────────────────────── static-at-namespace-scope ─────────────────────────

    @Test
    @DisplayName("anonymous-namespace reports an unnamed namespace inside a namespace")
    void anonymousNamespace_flagsANestedUnnamedNamespace() {
        assertEquals(1, count(new AnonymousNamespaceChecker(), """
                namespace outer { namespace { int hidden; } }
                """));
    }

    @Test
    @DisplayName("anonymous-namespace keeps quiet for named nested namespaces")
    void anonymousNamespace_silentOnNamedNestedNamespaces() {
        assertEquals(0, count(new AnonymousNamespaceChecker(), """
                namespace outer { namespace inner { int visible; } }
                """));
    }

    @Test
    @DisplayName("static-at-namespace-scope reports a function in a named namespace")
    void staticAtNamespaceScope_flags() {
        // A named namespace does not give the function internal linkage,
        // and the declaration does not say that it should have it.
        assertEquals(1, count(new StaticAtNamespaceScopeChecker(), """
                namespace app { int32_t exposed() { return 2; } }
                """));
    }

    @Test
    @DisplayName("static-at-namespace-scope keeps quiet for a static declaration")
    void staticAtNamespaceScope_silent() {
        // The static says that the entity belongs to this file alone.
        assertEquals(0, count(new StaticAtNamespaceScopeChecker(), """
                static int helper;
                """));
    }

    // ───────────────────────── using-declaration-in-header ─────────────────────────

    @Test
    @DisplayName("static-at-namespace-scope reports an object at namespace scope")
    void staticAtNamespaceScope_flagsAnObject() {
        // The same weakness in another shape: an object instead of a
        // function.
        assertEquals(1, count(new StaticAtNamespaceScopeChecker(), """
                int32_t shared_counter = 0;
                """));
    }

    @Test
    @DisplayName("static-at-namespace-scope keeps quiet for an entity in an unnamed namespace")
    void staticAtNamespaceScope_silentInAnUnnamedNamespace() {
        // An unnamed namespace gives the entity internal linkage, and the
        // declaration says so.
        assertEquals(0, count(new StaticAtNamespaceScopeChecker(), """
                namespace { int32_t hidden() { return 1; } }
                """));
    }

    @Test
    @DisplayName("static-at-namespace-scope keeps quiet for a static data member")
    void staticAtNamespaceScope_silentOnAStaticMember() {
        // A static member is a class member, not a namespace scope
        // declaration.
        assertEquals(0, count(new StaticAtNamespaceScopeChecker(), """
                class Widget { public: static int instances; };
                """));
    }

    @Test
    @DisplayName("using-declaration-in-header reports a using-declaration in a header")
    void usingDeclarationInHeader_flags() {
        assertEquals(1, countIn(new UsingDeclarationInHeaderChecker(), """
                using std::vector;
                """, "api.hpp"));
    }

    @Test
    @DisplayName("using-declaration-in-header keeps quiet in an implementation file")
    void usingDeclarationInHeader_silent() {
        assertEquals(0, countIn(new UsingDeclarationInHeaderChecker(), """
                using std::vector;
                """, "impl.cpp"));
    }

    // ───────────────────────── union ─────────────────────────

    @Test
    @DisplayName("using-declaration-in-header reports every using-declaration in the header")
    void usingDeclarationInHeader_flagsEveryUsingDeclaration() {
        // The rule reports each declaration on its own, so a header with
        // two of them produces two findings.
        assertEquals(2, countIn(new UsingDeclarationInHeaderChecker(), """
                using std::vector;
                using std::string;
                """, "api.hpp"));
    }

    @Test
    @DisplayName("using-declaration-in-header keeps quiet for a using-directive in the header")
    void usingDeclarationInHeader_silentOnAUsingDirective() {
        // A using-directive is a different construct, so the rule that
        // looks for using-declarations leaves it alone.
        assertEquals(0, countIn(new UsingDeclarationInHeaderChecker(), """
                namespace lib { }
                using namespace lib;
                """, "api.hpp"));
    }

    @Test
    @DisplayName("union reports a union type")
    void union_flags() {
        assertEquals(1, count(new UnionChecker(), """
                union Value { int as_int; float as_float; };
                """));
    }

    @Test
    @DisplayName("union keeps quiet for a struct")
    void union_silent() {
        assertEquals(0, count(new UnionChecker(), """
                struct Value { int as_int; };
                """));
    }

    // ───────────────────────── bit-field ─────────────────────────

    @Test
    @DisplayName("union reports every union type")
    void union_flagsEveryUnion() {
        // Each union is reported on its own, so two of them produce two
        // findings.
        assertEquals(2, count(new UnionChecker(), """
                union First { int as_int; };
                union Second { float as_float; };
                """));
    }

    @Test
    @DisplayName("union keeps quiet for a class")
    void union_silentOnAClass() {
        assertEquals(0, count(new UnionChecker(), """
                class Value { int as_int; };
                """));
    }

    @Test
    @DisplayName("bit-field reports a bit-field member")
    void bitField_flags() {
        assertEquals(1, count(new BitFieldChecker(), """
                struct Flags { unsigned ready : 1; };
                """));
    }

    @Test
    @DisplayName("bit-field keeps quiet for a plain member")
    void bitField_silent() {
        assertEquals(0, count(new BitFieldChecker(), """
                struct Flags { unsigned ready; };
                """));
    }

    // ───────────────────────── single-bit-signed-field ─────────────────────────

    @Test
    @DisplayName("bit-field reports every bit-field member")
    void bitField_flagsEveryBitFieldMember() {
        assertEquals(2, count(new BitFieldChecker(), """
                struct Flags { unsigned ready : 1; unsigned busy : 1; };
                """));
    }

    @Test
    @DisplayName("bit-field keeps quiet for an array member")
    void bitField_silentOnAnArrayMember() {
        // An array member has a size, so its layout is written down.
        assertEquals(0, count(new BitFieldChecker(), """
                struct Flags { unsigned ready[4]; };
                """));
    }

    @Test
    @DisplayName("single-bit-signed-field reports a single bit signed field")
    void singleBitSignedField_flags() {
        assertEquals(1, count(new SingleBitSignedFieldChecker(), """
                struct Flags { int ready : 1; };
                """));
    }

    @Test
    @DisplayName("single-bit-signed-field keeps quiet for wider and unsigned fields")
    void singleBitSignedField_silent() {
        assertEquals(0, count(new SingleBitSignedFieldChecker(), """
                struct Flags { int count : 4; unsigned ready : 1; };
                """));
    }

    // ───────────────────────── bitfield-inappropriate-type ─────────────────────────

    @Test
    @DisplayName("single-bit-signed-field reports an explicitly signed single bit field")
    void singleBitSignedField_flagsAnExplicitlySignedField() {
        assertEquals(1, count(new SingleBitSignedFieldChecker(), """
                struct Flags { signed ready : 1; };
                """));
    }

    @Test
    @DisplayName("single-bit-signed-field keeps quiet for an unsigned single bit field")
    void singleBitSignedField_silentOnAnUnsignedField() {
        // An unsigned single bit holds 0 or 1, so it is a flag already.
        assertEquals(0, count(new SingleBitSignedFieldChecker(), """
                struct Flags { unsigned ready : 1; };
                """));
    }

    @Test
    @DisplayName("bitfield-inappropriate-type reports a signed bit-field")
    void bitfieldInappropriateType_flags() {
        // A signed bit-field can hold a value that the bits it was given
        // cannot represent.
        assertEquals(1, count(new BitfieldInappropriateTypeChecker(), """
                struct Bad { signed int flag : 1; };
                """));
    }

    @Test
    @DisplayName("bitfield-inappropriate-type keeps quiet for a boolean bit-field")
    void bitfieldInappropriateType_silentForBool() {
        // The standard names bool as an appropriate type for a bit-field:
        // a boolean needs exactly one bit.
        assertEquals(0, count(new BitfieldInappropriateTypeChecker(), """
                struct Odd { bool ready : 1; };
                """));
    }

    @Test
    @DisplayName("bitfield-inappropriate-type keeps quiet for an unsigned bit-field")
    void bitfieldInappropriateType_silent() {
        // An unsigned bit-field holds only the values its bits can carry.
        assertEquals(0, count(new BitfieldInappropriateTypeChecker(), """
                struct Flags { unsigned ready : 1; };
                """));
    }

    @Test
    @DisplayName("bitfield-inappropriate-type reports a signed bit-field of a union")
    void bitfieldInappropriateType_flagsAUnionMember() {
        // The same weakness in another shape: a member of a union, and a
        // signed type that is not spelled out as signed.
        assertEquals(1, count(new BitfieldInappropriateTypeChecker(), """
                union Flags { long count : 8; };
                """));
    }

    // ───────────────────────── register-storage ─────────────────────────

    @Test
    @DisplayName("bitfield-inappropriate-type reports a bit-field of a floating point type")
    void bitfieldInappropriateType_flagsAFloatingPointField() {
        // A floating point bit-field has no layout at all.
        assertEquals(1, count(new BitfieldInappropriateTypeChecker(), """
                struct Odd { double ratio : 4; };
                """));
    }

    @Test
    @DisplayName("register-storage reports the register storage class")
    void registerStorage_flags() {
        assertEquals(1, count(new RegisterStorageChecker(), """
                void f() { register int value = 0; (void)value; }
                """));
    }

    @Test
    @DisplayName("register-storage keeps quiet for an ordinary local")
    void registerStorage_silent() {
        assertEquals(0, count(new RegisterStorageChecker(), """
                void f() { int value = 0; (void)value; }
                """));
    }

    // ───────────────────────── friend-declaration ─────────────────────────

    @Test
    @DisplayName("register-storage reports every register declaration")
    void registerStorage_flagsEveryRegisterDeclaration() {
        assertEquals(2, count(new RegisterStorageChecker(), """
                void f() {
                    register int first = 0;
                    register int second = 1;
                    (void)first;
                    (void)second;
                }
                """));
    }

    @Test
    @DisplayName("register-storage keeps quiet for a static declaration")
    void registerStorage_silentOnAStaticDeclaration() {
        // Another storage class on the same kind of declaration.
        assertEquals(0, count(new RegisterStorageChecker(), """
                static int value = 0;
                """));
    }

    @Test
    @DisplayName("friend-declaration reports a friend declaration")
    void friendDeclaration_flags() {
        assertEquals(1, count(new FriendDeclarationChecker(), """
                class Widget {
                    friend void peek(Widget &);
                };
                """));
    }

    @Test
    @DisplayName("friend-declaration keeps quiet for an ordinary member declaration")
    void friendDeclaration_silent() {
        assertEquals(0, count(new FriendDeclarationChecker(), """
                class Widget {
                public:
                    void reset() { }
                };
                """));
    }

    // ───────────────────────── multiple-declaration ─────────────────────────

    @Test
    @DisplayName("friend-declaration reports a friend class declaration")
    void friendDeclaration_flagsAFriendClass() {
        assertEquals(1, count(new FriendDeclarationChecker(), """
                class Widget {
                    friend class Helper;
                };
                """));
    }

    @Test
    @DisplayName("friend-declaration keeps quiet for a member declaration with the same signature")
    void friendDeclaration_silentOnAMemberWithTheSameSignature() {
        // The same declaration without the friend keyword grants no
        // access to the private part.
        assertEquals(0, count(new FriendDeclarationChecker(), """
                class Widget {
                public:
                    void peek(Widget &);
                };
                """));
    }

    @Test
    @DisplayName("multiple-declaration reports a declaration with two declarators")
    void multipleDeclaration_flags() {
        assertEquals(1, count(new MultipleDeclarationChecker(), """
                int width, height;
                """));
    }

    @Test
    @DisplayName("multiple-declaration keeps quiet for a single declarator")
    void multipleDeclaration_silent() {
        assertEquals(0, count(new MultipleDeclarationChecker(), """
                int width;
                """));
    }

    // ───────────────────────── declaration-after-statement ─────────────────────────

    @Test
    @DisplayName("multiple-declaration reports every declaration with two declarators")
    void multipleDeclaration_flagsEveryMultiDeclaratorDeclaration() {
        // Each declaration with two declarators is reported on its own.
        assertEquals(2, count(new MultipleDeclarationChecker(), """
                int width, height;
                int depth, mass;
                """));
    }

    @Test
    @DisplayName("multiple-declaration keeps quiet for two single declarator declarations")
    void multipleDeclaration_silentOnTwoSingleDeclaratorDeclarations() {
        // The same two names, declared one by one.
        assertEquals(0, count(new MultipleDeclarationChecker(), """
                int width;
                int height;
                """));
    }

    @Test
    @DisplayName("declaration-after-statement reports a declaration that reads like a call")
    void declarationAfterStatement_flags() {
        // The line ends in "f();", which is the shape of a call to f.
        assertEquals(1, count(new DeclarationAfterStatementChecker(), """
                extern int32_t f();
                """));
    }

    @Test
    @DisplayName("declaration-after-statement keeps quiet for a declaration with parameters")
    void declarationAfterStatement_silent() {
        // "f(int)" cannot be read as a call, because the argument list of a
        // call holds expressions and not types.
        assertEquals(0, count(new DeclarationAfterStatementChecker(), """
                void f(int);
                """));
    }

    // ───────────────────────── local-var-hiding ─────────────────────────

    @Test
    @DisplayName("declaration-after-statement reports a call-shaped declaration in a block")
    void declarationAfterStatement_flagsAfterANestedStatement() {
        // The same weakness in another shape: the declaration sits in a
        // block, where a statement could stand beside it.
        assertEquals(1, count(new DeclarationAfterStatementChecker(), """
                void g() { extern int32_t f(); }
                """));
    }

    @Test
    @DisplayName("declaration-after-statement keeps quiet for a call in an initializer")
    void declarationAfterStatement_silentWhenTheDeclarationIsInItsOwnBlock() {
        // The call is the initializer of a named variable, so the line
        // reads as a declaration.
        assertEquals(0, count(new DeclarationAfterStatementChecker(), """
                void g() { int32_t y = f(); (void)y; }
                """));
    }

    @Test
    @DisplayName("declaration-after-statement keeps quiet for a member declaration")
    void declarationAfterStatement_silentOnAMemberDeclaration() {
        // A class body holds member declarations and no statements, so a
        // member declaration is never read as a statement.
        assertEquals(0, count(new DeclarationAfterStatementChecker(), """
                class Widget { public: void reset(); };
                """));
    }

    @Test
    @DisplayName("local-var-hiding reports a local that hides a parameter")
    void localVarHiding_flags() {
        assertEquals(1, count(new LocalVarHidingChecker(), """
                void f(int value) {
                    int value = 2;
                    (void)value;
                }
                """));
    }

    @Test
    @DisplayName("local-var-hiding keeps quiet for a distinct local name")
    void localVarHiding_silent() {
        assertEquals(0, count(new LocalVarHidingChecker(), """
                void f(int value) {
                    int other = 2;
                    (void)other;
                    (void)value;
                }
                """));
    }

    // ───────────────────────── enum-non-namespace-scope ─────────────────────────

    @Test
    @DisplayName("local-var-hiding reports a local that hides a file scope variable")
    void localVarHiding_flagsALocalThatHidesAFileScopeVariable() {
        assertEquals(1, count(new LocalVarHidingChecker(), """
                int value = 0;
                void f() {
                    int value = 2;
                    (void)value;
                }
                """));
    }

    @Test
    @DisplayName("local-var-hiding keeps quiet when the outer name is a function")
    void localVarHiding_silentWhenTheOuterNameIsAFunction() {
        // The outer name is a function, not a variable, so the local does
        // not hide an object.
        assertEquals(0, count(new LocalVarHidingChecker(), """
                void helper() { }
                void f() {
                    int helper = 0;
                    (void)helper;
                }
                """));
    }

    @Test
    @DisplayName("enum-non-namespace-scope reports an enum at class scope")
    void enumNonNamespaceScope_flags() {
        assertEquals(1, count(new EnumAtNonNamespaceScopeChecker(), """
                class Widget {
                public:
                    enum State { Idle, Busy };
                };
                """));
    }

    @Test
    @DisplayName("enum-non-namespace-scope keeps quiet for an enum at namespace scope")
    void enumNonNamespaceScope_silent() {
        assertEquals(0, count(new EnumAtNonNamespaceScopeChecker(), """
                enum State { Idle, Busy };
                """));
    }

    // ───────────────────────── unscoped-enum ─────────────────────────

    @Test
    @DisplayName("enum-non-namespace-scope reports an enum inside a function")
    void enumNonNamespaceScope_flagsAnEnumInAFunction() {
        assertEquals(1, count(new EnumAtNonNamespaceScopeChecker(), """
                void f() {
                    enum State { Idle, Busy };
                    (void)Idle;
                }
                """));
    }

    @Test
    @DisplayName("enum-non-namespace-scope keeps quiet for an enum inside a named namespace")
    void enumNonNamespaceScope_silentInANamedNamespace() {
        // A named namespace is namespace scope, so the enum stays a type
        // that can be named from outside.
        assertEquals(0, count(new EnumAtNonNamespaceScopeChecker(), """
                namespace lib { enum State { Idle, Busy }; }
                """));
    }

    @Test
    @DisplayName("unscoped-enum reports an enum without a fixed underlying type")
    void unscopedEnum_flags() {
        assertEquals(1, count(new UnscopedEnumChecker(), """
                enum State { Idle, Busy };
                """));
    }

    @Test
    @DisplayName("unscoped-enum keeps quiet for a scoped enum")
    void unscopedEnum_silent() {
        assertEquals(0, count(new UnscopedEnumChecker(), """
                enum class State { Idle, Busy };
                """));
    }

    // ───────────────────────── enum-forward-declaration ─────────────────────────

    @Test
    @DisplayName("unscoped-enum reports an unscoped enum inside a namespace")
    void unscopedEnum_flagsAnEnumInANamespace() {
        assertEquals(1, count(new UnscopedEnumChecker(), """
                namespace lib { enum State { Idle, Busy }; }
                """));
    }

    @Test
    @DisplayName("unscoped-enum keeps quiet for an unscoped enum with a fixed underlying type")
    void unscopedEnum_silentOnAFixedUnderlyingType() {
        // The underlying type is written down, so the layout is part of
        // the declaration.
        assertEquals(0, count(new UnscopedEnumChecker(), """
                enum State : int { Idle };
                """));
    }

    @Test
    @DisplayName("enum-forward-declaration reports an opaque enum declaration")
    void enumForwardDeclaration_flags() {
        assertEquals(1, count(new EnumForwardDeclarationChecker(), """
                enum State : int;
                """));
    }

    @Test
    @DisplayName("enum-forward-declaration keeps quiet for a defined enum")
    void enumForwardDeclaration_silent() {
        assertEquals(0, count(new EnumForwardDeclarationChecker(), """
                enum State : int { Idle };
                """));
    }

    // ───────────────────────── enum-duplicate-value ─────────────────────────

    @Test
    @DisplayName("enum-forward-declaration reports every opaque enum declaration")
    void enumForwardDeclaration_flagsEveryOpaqueEnum() {
        assertEquals(2, count(new EnumForwardDeclarationChecker(), """
                enum State : int;
                enum Status : unsigned;
                """));
    }

    @Test
    @DisplayName("enum-forward-declaration keeps quiet for an enum without a fixed underlying type")
    void enumForwardDeclaration_silentOnAPlainEnum() {
        // A plain enum defines its enumerators, so it is not a forward
        // declaration.
        assertEquals(0, count(new EnumForwardDeclarationChecker(), """
                enum State { Idle };
                """));
    }

    @Test
    @DisplayName("enum-duplicate-value reports an enumerator that reuses a value")
    void enumDuplicateValue_flags() {
        assertEquals(1, count(new EnumDuplicateValueChecker(), """
                enum State { Idle = 1, Busy = 1 };
                """));
    }

    @Test
    @DisplayName("enum-duplicate-value keeps quiet for distinct values")
    void enumDuplicateValue_silent() {
        assertEquals(0, count(new EnumDuplicateValueChecker(), """
                enum State { Idle = 1, Busy = 2 };
                """));
    }

    // ───────────────────────── implicit-int-declaration ─────────────────────────

    @Test
    @DisplayName("enum-duplicate-value reports every enumerator that reuses a value")
    void enumDuplicateValue_flagsEveryDuplicate() {
        // The third enumerator reuses the value as well, so it adds a
        // second finding.
        assertEquals(2, count(new EnumDuplicateValueChecker(), """
                enum State { Idle = 1, Busy = 1, Later = 1 };
                """));
    }

    @Test
    @DisplayName("enum-duplicate-value keeps quiet when the second enumerator takes the next value")
    void enumDuplicateValue_silentOnAnImplicitNextValue() {
        // The second enumerator has no written value, so it takes the
        // value after the first one.
        assertEquals(0, count(new EnumDuplicateValueChecker(), """
                enum State { Idle = 1, Busy };
                """));
    }

    @Test
    @DisplayName("implicit-int-declaration reports a declaration without a type")
    void implicitIntDeclaration_flags() {
        assertEquals(1, countC(new ImplicitIntDeclarationChecker(), """
                counter;
                """));
    }

    @Test
    @DisplayName("implicit-int-declaration keeps quiet for an explicit type")
    void implicitIntDeclaration_silent() {
        assertEquals(0, countC(new ImplicitIntDeclarationChecker(), """
                int counter;
                """));
    }

    // ───────────────────────── old-style-parameter-list ─────────────────────────

    @Test
    @DisplayName("implicit-int-declaration reports every declaration without a type")
    void implicitIntDeclaration_flagsEveryImplicitInt() {
        assertEquals(2, countC(new ImplicitIntDeclarationChecker(), """
                counter;
                value;
                """));
    }

    @Test
    @DisplayName("implicit-int-declaration keeps quiet for a declaration whose type is a typedef")
    void implicitIntDeclaration_silentOnATypedefType() {
        // The type is spelled out through a type name, so it is not an
        // implicit int.
        assertEquals(0, countC(new ImplicitIntDeclarationChecker(), """
                typedef int Counter;
                Counter counter;
                """));
    }

    @Test
    @DisplayName("old-style-parameter-list reports an empty parameter list in C")
    void oldStyleParameterList_flags() {
        assertEquals(1, countC(new OldStyleParameterListChecker(), """
                int compute();
                """));
    }

    @Test
    @DisplayName("old-style-parameter-list keeps quiet for a void parameter list")
    void oldStyleParameterList_silent() {
        assertEquals(0, countC(new OldStyleParameterListChecker(), """
                int compute(void);
                """));
    }

    // ───────────────────────── restrict-qualifier ─────────────────────────

    @Test
    @DisplayName("old-style-parameter-list reports a function definition with an empty parameter list")
    void oldStyleParameterList_flagsADefinition() {
        assertEquals(1, countC(new OldStyleParameterListChecker(), """
                int compute() { return 0; }
                """));
    }

    @Test
    @DisplayName("old-style-parameter-list keeps quiet for a spelled out parameter list")
    void oldStyleParameterList_silentOnASpelledOutParameterList() {
        // The list is written out, so the interface says what it accepts.
        assertEquals(0, countC(new OldStyleParameterListChecker(), """
                int compute(int value);
                """));
    }

    @Test
    @DisplayName("restrict-qualifier reports the restrict qualifier")
    void restrictQualifier_flags() {
        assertEquals(1, countC(new RestrictQualifierChecker(), """
                void f(void) { int * restrict value = 0; (void)value; }
                """));
    }

    @Test
    @DisplayName("restrict-qualifier keeps quiet for an ordinary pointer")
    void restrictQualifier_silent() {
        assertEquals(0, countC(new RestrictQualifierChecker(), """
                void f(void) { int * value = 0; (void)value; }
                """));
    }

    // ───────────────────────── inline-without-static ─────────────────────────

    @Test
    @DisplayName("restrict-qualifier reports the restrict qualifier on a parameter")
    void restrictQualifier_flagsOnAParameter() {
        assertEquals(1, countC(new RestrictQualifierChecker(), """
                void f(int * restrict value) { (void)value; }
                """));
    }

    @Test
    @DisplayName("restrict-qualifier keeps quiet for a const pointer")
    void restrictQualifier_silentOnAConstPointer() {
        // Another qualifier on the same pointer, but not the promise the
        // rule looks for.
        assertEquals(0, countC(new RestrictQualifierChecker(), """
                void f(void) { int * const value = 0; (void)value; }
                """));
    }

    @Test
    @DisplayName("inline-without-static reports an inline function with external linkage")
    void inlineWithoutStatic_flags() {
        assertEquals(1, count(new InlineWithoutStaticChecker(), """
                inline void compute() { }
                """));
    }

    @Test
    @DisplayName("inline-without-static keeps quiet for a static inline function")
    void inlineWithoutStatic_silent() {
        assertEquals(0, count(new InlineWithoutStaticChecker(), """
                static inline void compute() { }
                """));
    }

    // ───────────────────────── flexible-array-member ─────────────────────────

    @Test
    @DisplayName("inline-without-static reports an inline function with arguments")
    void inlineWithoutStatic_flagsAFunctionWithArguments() {
        assertEquals(1, count(new InlineWithoutStaticChecker(), """
                inline int add(int a, int b) { return a + b; }
                """));
    }

    @Test
    @DisplayName("inline-without-static keeps quiet for an inline function in an unnamed namespace")
    void inlineWithoutStatic_silentInAnUnnamedNamespace() {
        // A function in an unnamed namespace has internal linkage, so
        // there is no second definition to choose from.
        assertEquals(0, count(new InlineWithoutStaticChecker(), """
                namespace { inline void compute() { } }
                """));
    }

    @Test
    @DisplayName("flexible-array-member reports a member of unknown size")
    void flexibleArrayMember_flags() {
        assertEquals(1, countC(new FlexibleArrayMemberChecker(), """
                struct Packet { int length; char payload[]; };
                """));
    }

    @Test
    @DisplayName("flexible-array-member keeps quiet for a sized member")
    void flexibleArrayMember_silent() {
        assertEquals(0, countC(new FlexibleArrayMemberChecker(), """
                struct Packet { int length; char payload[16]; };
                """));
    }

    // ───────────────────────── variable-length-array ─────────────────────────

    @Test
    @DisplayName("flexible-array-member reports every flexible array member")
    void flexibleArrayMember_flagsEveryFlexibleArrayMember() {
        assertEquals(2, countC(new FlexibleArrayMemberChecker(), """
                struct Packet { int length; char payload[]; };
                struct Frame { int kind; unsigned char body[]; };
                """));
    }

    @Test
    @DisplayName("flexible-array-member keeps quiet for a struct without an array member")
    void flexibleArrayMember_silentWithoutAnArrayMember() {
        // No member of unknown size, so the size of the struct is known.
        assertEquals(0, countC(new FlexibleArrayMemberChecker(), """
                struct Packet { int length; };
                """));
    }

    @Test
    @DisplayName("variable-length-array reports an array sized by a parameter")
    void variableLengthArray_flags() {
        assertEquals(1, count(new VariableLengthArrayChecker(), """
                void f(int count) { int values[count]; (void)values; }
                """));
    }

    @Test
    @DisplayName("variable-length-array keeps quiet for a constant size")
    void variableLengthArray_silent() {
        assertEquals(0, count(new VariableLengthArrayChecker(), """
                void f() { int values[4]; (void)values; }
                """));
    }

    // ───────────────────────── array-brace-initializer ─────────────────────────

    @Test
    @DisplayName("variable-length-array reports an array sized by a mutable local")
    void variableLengthArray_flagsAnArraySizedByAMutableLocal() {
        assertEquals(1, count(new VariableLengthArrayChecker(), """
                void f() { int count = 4; int values[count]; (void)values; }
                """));
    }

    @Test
    @DisplayName("variable-length-array keeps quiet for an array sized by a const local")
    void variableLengthArray_silentOnAnArraySizedByAConstLocal() {
        // The size is a constant expression, so the array is not a
        // variable-length array.
        assertEquals(0, count(new VariableLengthArrayChecker(), """
                void f() { const int count = 4; int values[count]; (void)values; }
                """));
    }

    @Test
    @DisplayName("array-brace-initializer reports a row without braces")
    void arrayBraceInitializer_flags() {
        assertEquals(1, count(new ArrayBraceInitializerChecker(), """
                int grid[2][3] = {1, 2, 3, 4, 5, 6};
                """));
    }

    @Test
    @DisplayName("array-brace-initializer keeps quiet when every row is braced")
    void arrayBraceInitializer_silent() {
        assertEquals(0, count(new ArrayBraceInitializerChecker(), """
                int grid[2][3] = {{1, 2, 3}, {4, 5, 6}};
                """));
    }

    // ───────────────────────── partial-array-init ─────────────────────────

    @Test
    @DisplayName("array-brace-initializer reports an aggregate member without braces")
    void arrayBraceInitializer_flagsAnAggregateMemberWithoutBraces() {
        // The member of the struct is an array, and the initializer gives
        // its values without a brace of its own.
        assertEquals(1, count(new ArrayBraceInitializerChecker(), """
                struct Grid { int row[3]; } grid = { 1, 2, 3 };
                """));
    }

    @Test
    @DisplayName("array-brace-initializer keeps quiet when the aggregate member is braced")
    void arrayBraceInitializer_silentOnABracedAggregateMember() {
        // The same member, with a brace of its own.
        assertEquals(0, count(new ArrayBraceInitializerChecker(), """
                struct Grid { int row[3]; } grid = { { 1, 2, 3 } };
                """));
    }

    @Test
    @DisplayName("partial-array-init reports an array that is not fully initialized")
    void partialArrayInit_flags() {
        assertEquals(1, count(new PartialArrayInitChecker(), """
                int values[3] = {1, 2};
                """));
    }

    @Test
    @DisplayName("partial-array-init keeps quiet for a fully initialized array")
    void partialArrayInit_silent() {
        assertEquals(0, count(new PartialArrayInitChecker(), """
                int values[3] = {1, 2, 3};
                """));
    }

    // ───────────────────────── duplicate-initializer ─────────────────────────

    @Test
    @DisplayName("partial-array-init reports a two dimensional array with missing elements")
    void partialArrayInit_flagsATwoDimensionalArray() {
        assertEquals(1, count(new PartialArrayInitChecker(), """
                int grid[2][3] = { {1, 2, 3} };
                """));
    }

    @Test
    @DisplayName("partial-array-init keeps quiet for a fully initialized two dimensional array")
    void partialArrayInit_silentOnAFullTwoDimensionalArray() {
        assertEquals(0, count(new PartialArrayInitChecker(), """
                int grid[2][3] = { {1, 2, 3}, {4, 5, 6} };
                """));
    }

    @Test
    @DisplayName("duplicate-initializer reports an element that is initialized twice")
    void duplicateInitializer_flags() {
        assertEquals(1, count(new DuplicateInitializerChecker(), """
                struct Pair { int left; int right; };
                Pair pair = { .left = 1, .left = 2 };
                """));
    }

    @Test
    @DisplayName("duplicate-initializer keeps quiet for distinct elements")
    void duplicateInitializer_silent() {
        assertEquals(0, count(new DuplicateInitializerChecker(), """
                struct Pair { int left; int right; };
                Pair pair = { .left = 1, .right = 2 };
                """));
    }

    // ───────────────────────── string-literal-to-non-const ─────────────────────────

    @Test
    @DisplayName("duplicate-initializer reports the later of two designators of the same element")
    void duplicateInitializer_flagsTheLaterDesignator() {
        assertEquals(1, count(new DuplicateInitializerChecker(), """
                struct Pair { int left; int right; };
                Pair pair = { .left = 1, .right = 2, .left = 3 };
                """));
    }

    @Test
    @DisplayName("duplicate-initializer keeps quiet for designators of different nested elements")
    void duplicateInitializer_silentOnDifferentNestedElements() {
        // The two designators name two different elements of the nested
        // member.
        assertEquals(0, count(new DuplicateInitializerChecker(), """
                struct Inner { int a; int b; };
                struct Outer { Inner inner; int c; };
                Outer outer = { .inner.a = 1, .inner.b = 2 };
                """));
    }

    @Test
    @DisplayName("string-literal-to-non-const reports a literal in a writable pointer")
    void stringLiteralToNonConst_flags() {
        assertEquals(1, count(new StringLiteralToNonConstChecker(), """
                void f() { char *text = "hello"; (void)text; }
                """));
    }

    @Test
    @DisplayName("string-literal-to-non-const keeps quiet for a const pointer")
    void stringLiteralToNonConst_silent() {
        assertEquals(0, count(new StringLiteralToNonConstChecker(), """
                void f() { const char *text = "hello"; (void)text; }
                """));
    }

    // ───────────────────────── pointer-nesting-depth ─────────────────────────

    @Test
    @DisplayName("string-literal-to-non-const reports a literal in a const pointer")
    void stringLiteralToNonConst_flagsAConstPointer() {
        // The pointer itself is const, but the literal it points to is
        // still writable through it.
        assertEquals(1, count(new StringLiteralToNonConstChecker(), """
                void f() { char * const text = "hello"; (void)text; }
                """));
    }

    @Test
    @DisplayName("string-literal-to-non-const keeps quiet for a character array")
    void stringLiteralToNonConst_silentOnACharacterArray() {
        // An array is not a pointer, so there is nothing to write
        // through.
        assertEquals(0, count(new StringLiteralToNonConstChecker(), """
                void f() { char text[] = "hello"; (void)text; }
                """));
    }

    @Test
    @DisplayName("pointer-nesting-depth reports a declaration with three levels of indirection")
    void pointerNestingDepth_flags() {
        assertEquals(1, count(new PointerNestingDepthChecker(), """
                int32_t*** bad;
                """));
    }

    @Test
    @DisplayName("pointer-nesting-depth keeps quiet for two levels of indirection")
    void pointerNestingDepth_silent() {
        assertEquals(0, count(new PointerNestingDepthChecker(), """
                int32_t** ok_two;
                """));
    }

    @Test
    @DisplayName("pointer-nesting-depth reports a declaration with four levels of indirection")
    void pointerNestingDepth_flagsFourLevels() {
        assertEquals(1, count(new PointerNestingDepthChecker(), """
                int32_t**** worse;
                """));
    }

    @Test
    @DisplayName("pointer-nesting-depth keeps quiet for a function that returns a pointer")
    void pointerNestingDepth_silentOnASingleLevel() {
        // A function is not an object, so the pointers of its declarator
        // belong to its return type.
        assertEquals(0, count(new PointerNestingDepthChecker(), """
                int32_t*** build();
                """));
    }

    @Test
    @DisplayName("pointer-nesting-depth reports a local declaration with three levels of indirection")
    void pointerNestingDepth_flagsALocalDeclaration() {
        // The same weakness in another shape: the declaration sits in a
        // block.
        assertEquals(1, count(new PointerNestingDepthChecker(), """
                void f() { int32_t*** deep = 0; (void)deep; }
                """));
    }

    // ───────────────────────── sizeof-pointer-type ─────────────────────────

    @Test
    @DisplayName("pointer-nesting-depth keeps quiet for a typedef")
    void pointerNestingDepth_silentOnATypedef() {
        // A typedef introduces a type name and not an object.
        assertEquals(0, count(new PointerNestingDepthChecker(), """
                typedef int32_t*** Deep;
                """));
    }

    @Test
    @DisplayName("sizeof-pointer-type reports sizeof applied to a pointer")
    void sizeofPointerType_flags() {
        assertEquals(1, count(new SizeofPointerTypeChecker(), """
                void f() {
                    char *text = 0;
                    unsigned long size = sizeof(text);
                    (void)size;
                }
                """));
    }

    @Test
    @DisplayName("sizeof-pointer-type keeps quiet for sizeof applied to an array")
    void sizeofPointerType_silent() {
        assertEquals(0, count(new SizeofPointerTypeChecker(), """
                void f() {
                    int values[4];
                    unsigned long size = sizeof(values);
                    (void)size;
                }
                """));
    }

    // ───────────────────────── static-member-not-final ─────────────────────────

    @Test
    @DisplayName("sizeof-pointer-type reports sizeof applied to a pointer parameter")
    void sizeofPointerType_flagsAPointerType() {
        // The pointer is a parameter here, so the size is the size of
        // the pointer rather than the size of the object.
        assertEquals(1, count(new SizeofPointerTypeChecker(), """
                void f(char *text) {
                    unsigned long size = sizeof(text);
                    (void)size;
                }
                """));
    }

    @Test
    @DisplayName("sizeof-pointer-type keeps quiet for sizeof applied to a scalar")
    void sizeofPointerType_silentOnAScalar() {
        // The operand is not a pointer, so the result is the size of the
        // object.
        assertEquals(0, count(new SizeofPointerTypeChecker(), """
                void f() {
                    int value = 0;
                    unsigned long size = sizeof(value);
                    (void)size;
                }
                """));
    }

    @Test
    @DisplayName("static-member-not-final reports a public static member")
    void staticMemberNotFinal_flags() {
        assertEquals(1, count(new StaticMemberNotFinalChecker(), """
                class Widget {
                public:
                    static int instances;
                };
                """));
    }

    @Test
    @DisplayName("static-member-not-final keeps quiet for a final static member")
    void staticMemberNotFinal_silent() {
        assertEquals(0, count(new StaticMemberNotFinalChecker(), """
                class Widget {
                public:
                    static const int instances = 0;
                };
                """));
    }

    // ───────────────────────── struct-implementation-exposed ─────────────────────────

    @Test
    @DisplayName("static-member-not-final reports a public static member of a struct")
    void staticMemberNotFinal_flagsAPublicStaticMemberOfAStruct() {
        // A struct starts public, so the member is part of the interface
        // of the type.
        assertEquals(1, count(new StaticMemberNotFinalChecker(), """
                struct Widget {
                    static int instances;
                };
                """));
    }

    @Test
    @DisplayName("static-member-not-final keeps quiet for a private static member")
    void staticMemberNotFinal_silentOnAPrivateStaticMember() {
        // A private member cannot be written from outside the class, so
        // the value stays under the class's control.
        assertEquals(0, count(new StaticMemberNotFinalChecker(), """
                class Widget {
                private:
                    static int instances;
                };
                """));
    }

    @Test
    @DisplayName("struct-implementation-exposed reports a struct defined in a header")
    void structImplementationExposed_flags() {
        assertEquals(1, countIn(new StructImplementationExposedChecker(), """
                struct Widget { int field; };
                """, "api.hpp"));
    }

    @Test
    @DisplayName("struct-implementation-exposed keeps quiet in an implementation file")
    void structImplementationExposed_silent() {
        assertEquals(0, countIn(new StructImplementationExposedChecker(), """
                struct Widget { int field; };
                """, "impl.cpp"));
    }

    @Test
    @DisplayName("struct-implementation-exposed reports a class defined in a header")
    void structImplementationExposed_flagsAClassInAHeader() {
        assertEquals(1, countIn(new StructImplementationExposedChecker(), """
                class Widget { public: int field; };
                """, "api.hpp"));
    }

    @Test
    @DisplayName("struct-implementation-exposed keeps quiet for a type only declared in a header")
    void structImplementationExposed_silentOnADeclaredType() {
        // A type that is merely declared has no members and exposes
        // nothing.
        assertEquals(0, countIn(new StructImplementationExposedChecker(), """
                struct Widget;
                """, "api.hpp"));
    }
}
