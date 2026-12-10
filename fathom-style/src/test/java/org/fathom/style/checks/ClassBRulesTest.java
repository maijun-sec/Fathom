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
package org.fathom.style.checks;

import static org.fathom.style.RuleTestSupport.count;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import org.junit.jupiter.api.Test;

import org.fathom.style.ast.AstChecker;
import org.fathom.style.ast.AstParser;

/**
 * Tests for the class rules of part B: the rules about classes, about the
 * memory a class manages, and about the exceptions it handles.
 *
 * <p>Every rule gets a positive test - a snippet that must produce exactly
 * the expected number of findings - and a negative test - a structurally
 * similar snippet that must produce none.</p>
 *
 * <p>None of these rules has a MISRA C++:2023 example file, so there are no
 * example-file assertions here.</p>
 *
 * <p>The tests of the class rules of part A live in
 * {@code ClassRulesTest}.</p>
 */
class ClassBRulesTest {

    // ─────────────────────── virtual call in constructor ───────────────────────

    @Test
    void virtualCallInConstructor_flagsVirtualCallInConstructor() {
        assertEquals(1, count(new VirtualCallInConstructorChecker(),
                "class Base { public: virtual void f() {} };\n"
                        + "class Derived : public Base {\n"
                        + "public:\n"
                        + "    Derived() { f(); }\n"
                        + "    void f() override {}\n"
                        + "};"));
    }

    @Test
    void virtualCallInConstructor_silentOnNonVirtualCall() {
        assertEquals(0, count(new VirtualCallInConstructorChecker(),
                "class Base { public: void f() {} };\n"
                        + "class Derived : public Base {\n"
                        + "public:\n"
                        + "    Derived() { f(); }\n"
                        + "    void f() {}\n"
                        + "};"));
    }

    // ─────────────────────── multiple inheritance ───────────────────────

    @Test
    void multipleInheritance_flagsClassWithTwoBases() {
        assertEquals(1, count(new MultipleInheritanceChecker(),
                "class A {}; class B {}; class C : public A, public B {};"));
    }

    @Test
    void multipleInheritance_silentOnSingleBase() {
        assertEquals(0, count(new MultipleInheritanceChecker(),
                "class A {}; class C : public A {};"));
    }

    // ─────────────────────── new overload ───────────────────────

    @Test
    void newOverload_flagsOverloadedOperatorNew() {
        assertEquals(1, count(new NewOverloadChecker(),
                "void* operator new(unsigned long size) { return nullptr; }"));
    }

    @Test
    void newOverload_silentOnOrdinaryFunction() {
        assertEquals(0, count(new NewOverloadChecker(),
                "void* my_allocate(unsigned long size) { return nullptr; }"));
    }

    // ─────────────────────── delete overload ───────────────────────

    @Test
    void deleteOverload_flagsOverloadedOperatorDelete() {
        assertEquals(1, count(new DeleteOverloadChecker(),
                "void operator delete(void* p) { (void)p; }"));
    }

    @Test
    void deleteOverload_silentOnOrdinaryFunction() {
        assertEquals(0, count(new DeleteOverloadChecker(),
                "void my_release(void* p) { (void)p; }"));
    }

    // ─────────────────────── exception specification ───────────────────────

    @Test
    void exceptionSpec_flagsDynamicExceptionSpecification() {
        assertEquals(1, count(new ExceptionSpecChecker(),
                "void f() throw(int) { }"));
    }

    @Test
    void exceptionSpec_silentOnNoexceptAndOnPlainFunction() {
        assertEquals(0, count(new ExceptionSpecChecker(),
                "void f() noexcept { } void g() { } void no_throw() { }"));
    }

    // ─────────────────────── data race ───────────────────────

    @Test
    void dataRace_flagsVariableWrittenAndReachedFromTwoFunctions() {
        assertEquals(1, count(new DataRaceChecker(),
                "int g_counter = 0;\n"
                        + "void bump() { g_counter = g_counter + 1; }\n"
                        + "int read() { return g_counter; }\n"));
    }

    @Test
    void dataRace_silentWhenOneFunctionTouchesItOrItIsVolatile() {
        assertEquals(0, count(new DataRaceChecker(),
                "int g_counter = 0;\n"
                        + "void bump() { g_counter = g_counter + 1; }\n"
                        + "void local_only() { int x = 0; x = x + 1; }\n"
                        + "volatile int g_flag = 0;\n"
                        + "void set_flag() { g_flag = 1; }\n"
                        + "int get_flag() { return g_flag; }\n"));
    }

    // ─────────────────────── template specialization ───────────────────────

    @Test
    void templateSpecialization_flagsExplicitSpecialization() {
        assertEquals(1, count(new TemplateSpecializationChecker(),
                "template<typename T> struct Vec { T v; };\n"
                        + "template<> struct Vec<int> { int v; };\n"));
    }

    @Test
    void templateSpecialization_silentOnPrimaryTemplate() {
        assertEquals(0, count(new TemplateSpecializationChecker(),
                "template<typename T> struct Vec { T v; };\n"));
    }

    // ─────────────────────── implicit copy assignment ───────────────────────

    @Test
    void implicitCopyAssignment_flagsClassWithoutCopyAssignment() {
        assertEquals(1, count(new ImplicitCopyAssignmentChecker(),
                "class Holder { public: Holder(const Holder& other) { (void)other; } };"));
    }

    @Test
    void implicitCopyAssignment_silentWhenCopyAssignmentIsDeclared() {
        assertEquals(0, count(new ImplicitCopyAssignmentChecker(),
                "class Holder {\n"
                        + "public:\n"
                        + "    Holder(const Holder& other) { (void)other; }\n"
                        + "    Holder& operator=(const Holder& other) { return *this; }\n"
                        + "};"));
    }

    // ─────────────────────── explicit constructor ───────────────────────

    @Test
    void explicitConstructor_flagsSingleArgumentConstructor() {
        assertEquals(1, count(new ExplicitConstructorChecker(),
                "class Widget { public: Widget(int value) { (void)value; } };"));
    }

    @Test
    void explicitConstructor_silentOnExplicitConstructor() {
        assertEquals(0, count(new ExplicitConstructorChecker(),
                "class Widget { public: explicit Widget(int value) { (void)value; } };"));
    }

    // ─────────────────────── base destructor not virtual ───────────────────────

    @Test
    void baseDtorNotVirtual_flagsPolymorphicClassWithNonVirtualDestructor() {
        assertEquals(1, count(new BaseDtorNotVirtualChecker(),
                "class Base { public: virtual void f() {} ~Base() {} };"));
    }

    @Test
    void baseDtorNotVirtual_silentOnVirtualDestructor() {
        assertEquals(0, count(new BaseDtorNotVirtualChecker(),
                "class Base { public: virtual void f() {} virtual ~Base() {} };"));
    }

    // ─────────────────────── member initializer order ───────────────────────

    @Test
    void memberInitializerOrder_flagsInitializerOutOfDeclarationOrder() {
        assertEquals(1, count(new MemberInitializerOrderChecker(),
                "class Pair {\n"
                        + "public:\n"
                        + "    Pair() : second(2), first(1) { }\n"
                        + "    int first;\n"
                        + "    int second;\n"
                        + "};"));
    }

    @Test
    void memberInitializerOrder_silentOnDeclarationOrder() {
        assertEquals(0, count(new MemberInitializerOrderChecker(),
                "class Pair {\n"
                        + "public:\n"
                        + "    Pair() : first(1), second(2) { }\n"
                        + "    int first;\n"
                        + "    int second;\n"
                        + "};"));
    }

    // ─────────────────────── static member in header ───────────────────────

    @Test
    void staticMemberInHeader_flagsStaticMemberDefinedInHeader() {
        assertEquals(1, countIn("widget.h", new StaticMemberInHeaderChecker(),
                "class Widget { public: static int count = 0; };"));
    }

    @Test
    void staticMemberInHeader_silentWhenTheDefinitionIsInASourceFile() {
        assertEquals(0, countIn("widget.cpp", new StaticMemberInHeaderChecker(),
                "class Widget { public: static int count = 0; };"));
    }

    // ─────────────────────── new/delete mismatch ───────────────────────

    @Test
    void newDeleteMismatch_flagsDeleteOnAnArrayAllocation() {
        assertEquals(1, count(new NewDeleteMismatchChecker(),
                "void f() { int* p = new int[4]; delete p; }"));
    }

    @Test
    void newDeleteMismatch_silentOnMatchingAllocationAndDeallocation() {
        assertEquals(0, count(new NewDeleteMismatchChecker(),
                "void f() { int* p = new int(4); delete p; }"));
    }

    // ─────────────────────── new without delete ───────────────────────

    @Test
    void newWithoutDelete_flagsLocalPointerThatIsNeverDeleted() {
        assertEquals(1, count(new NewWithoutDeleteChecker(),
                "void f() { int* p = new int(4); (void)p; }"));
    }

    @Test
    void newWithoutDelete_silentWhenThePointerIsDeleted() {
        assertEquals(0, count(new NewWithoutDeleteChecker(),
                "void f() { int* p = new int(4); delete p; }"));
    }

    // ─────────────────────── new in loop ───────────────────────

    @Test
    void newInLoop_flagsAllocationInsideALoop() {
        assertEquals(1, count(new NewInLoopChecker(),
                "void f(int n) {\n"
                        + "    for (int i = 0; i < n; i++) {\n"
                        + "        int* p = new int(i);\n"
                        + "        delete p;\n"
                        + "    }\n"
                        + "}"));
    }

    @Test
    void newInLoop_silentOnAllocationOutsideALoop() {
        assertEquals(0, count(new NewInLoopChecker(),
                "void f(int n) { int* p = new int(n); delete p; }"));
    }

    // ─────────────────────── global new/delete ───────────────────────

    @Test
    void globalNewDelete_flagsNamespaceScopeOperatorNew() {
        assertEquals(1, count(new GlobalNewDeleteChecker(),
                "void* operator new(unsigned long size) { return nullptr; }"));
    }

    @Test
    void globalNewDelete_silentOnClassMemberOperatorNew() {
        assertEquals(0, count(new GlobalNewDeleteChecker(),
                "class Pool {\n"
                        + "public:\n"
                        + "    static void* operator new(unsigned long size) { return nullptr; }\n"
                        + "};"));
    }

    // ─────────────────────── new without exception safety ───────────────────────

    @Test
    void newNoExceptionSafety_flagsRawNewInAFunctionWithoutHandler() {
        assertEquals(1, count(new NewNoExceptionSafetyChecker(),
                "void f() { int* p = new int(4); (void)p; }"));
    }

    @Test
    void newNoExceptionSafety_silentWhenTheFunctionHasAHandler() {
        assertEquals(0, count(new NewNoExceptionSafetyChecker(),
                "void f() {\n"
                        + "    try { int* p = new int(4); (void)p; }\n"
                        + "    catch (...) { }\n"
                        + "}"));
    }

    // ─────────────────────── raw new in constructor ───────────────────────

    @Test
    void rawNewInCtor_flagsAllocationInsideAConstructor() {
        assertEquals(1, count(new RawNewInCtorChecker(),
                "class Widget {\n"
                        + "public:\n"
                        + "    Widget() { int* p = new int(4); delete p; }\n"
                        + "};"));
    }

    @Test
    void rawNewInCtor_silentOnConstructorWithoutAllocation() {
        assertEquals(0, count(new RawNewInCtorChecker(),
                "class Widget { public: Widget() { } };"));
    }

    // ─────────────────────── throw from constructor ───────────────────────

    @Test
    void throwFromCtor_flagsThrowInsideAConstructor() {
        assertEquals(1, count(new ThrowFromCtorChecker(),
                "class Widget { public: Widget() { throw 1; } };"));
    }

    @Test
    void throwFromCtor_silentOnThrowOutsideAConstructor() {
        assertEquals(0, count(new ThrowFromCtorChecker(),
                "class Widget { public: Widget() { } };\n"
                        + "void f() { throw 1; }"));
    }

    // ─────────────────────── throw from destructor ───────────────────────

    @Test
    void throwFromDtor_flagsThrowInsideADestructor() {
        assertEquals(1, count(new ThrowFromDtorChecker(),
                "class Widget { public: ~Widget() { throw 1; } };"));
    }

    @Test
    void throwFromDtor_silentOnThrowOutsideADestructor() {
        assertEquals(0, count(new ThrowFromDtorChecker(),
                "class Widget { public: Widget() { throw 1; } };"));
    }

    // ─────────────────────── throw from swap ───────────────────────

    @Test
    void throwFromSwap_flagsThrowInsideASwapFunction() {
        assertEquals(1, count(new ThrowFromSwapChecker(),
                "class Widget {\n"
                        + "public:\n"
                        + "    void swap(Widget& other) { (void)other; throw 1; }\n"
                        + "};"));
    }

    @Test
    void throwFromSwap_silentOnThrowInsideAnotherFunction() {
        assertEquals(0, count(new ThrowFromSwapChecker(),
                "class Widget {\n"
                        + "public:\n"
                        + "    void exchange(Widget& other) { (void)other; throw 1; }\n"
                        + "};"));
    }

    // ─────────────────────── catch-all without rethrow ───────────────────────

    @Test
    void catchAllNoRethrow_flagsCatchAllHandlerWithoutRethrow() {
        assertEquals(1, count(new CatchAllNoRethrowChecker(),
                "void f() { try { g(); } catch (...) { } }"));
    }

    @Test
    void catchAllNoRethrow_silentOnCatchAllHandlerThatRethrows() {
        assertEquals(0, count(new CatchAllNoRethrowChecker(),
                "void f() { try { g(); } catch (...) { throw; } }"));
    }

    // ─────────────────────── catch by value ───────────────────────

    @Test
    void catchByValue_flagsExceptionCaughtByValue() {
        assertEquals(1, count(new CatchByValueChecker(),
                "void f() { try { g(); } catch (MyError e) { (void)e; } }"));
    }

    @Test
    void catchByValue_silentOnExceptionCaughtByReference() {
        assertEquals(0, count(new CatchByValueChecker(),
                "void f() { try { g(); } catch (const MyError& e) { (void)e; } }"));
    }

    // ─────────────────────────── helpers ───────────────────────────

    /**
     * Runs a rule over a snippet that is parsed under a given file name, for
     * the rules that depend on the name of the file the snippet came from.
     */
    private static int countIn(String fileName, AstChecker rule, String source) {
        IASTTranslationUnit unit = AstParser.parse(source, true, List.of(), fileName);
        return count(rule, unit);
    }
}
