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

import static io.github.maijunsec.fathom.style.RuleTestSupport.count;
import static io.github.maijunsec.fathom.style.RuleTestSupport.run;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.tac.ir.SourceLocation;

import io.github.maijunsec.fathom.style.ast.AstChecker;
import io.github.maijunsec.fathom.style.ast.AstParser;

/**
 * Tests for the class rules of part B: the rules about classes, about the
 * memory a class manages, and about the exceptions it handles.
 *
 * <p>Every rule gets a positive test - a snippet that must produce exactly
 * the expected number of findings - and a negative test - a structurally
 * similar snippet that must produce none.</p>
 *
 * <p>The rules that a MISRA C++:2023 example file covers are checked
 * against that file as well: the example file marks the non-compliant
 * instances with a "Non-compliant" comment and the compliant ones with a
 * "Compliant" comment; no finding may land on a line that is marked
 * compliant only.</p>
 *
 * <p>The tests of the class rules of part A live in
 * {@code ClassRulesTest}.</p>
 */
class ClassBRulesTest {

    /** The directory that holds the MISRA C++:2023 example files. */
    private static final Path EXAMPLES = Paths.get(
            "D:\\work\\workspace\\idea\\engine\\Fathom",
            "fathom-rules", "docs", "misra-cpp-2023", "testcases");

    private static String example(String section) throws IOException {
        return Files.readString(EXAMPLES.resolve(section + ".cpp"));
    }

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

    @Test
    void virtualCallInConstructor_flagsVirtualCallInDestructor() {
        assertEquals(1, count(new VirtualCallInConstructorChecker(),
                "class Base { public: virtual void f() {} };\n"
                        + "class Derived : public Base {\n"
                        + "public:\n"
                        + "    ~Derived() { f(); }\n"
                        + "    void f() override {}\n"
                        + "};"));
    }

    @Test
    void virtualCallInConstructor_silentOnVirtualCallOfAnotherClass() {
        assertEquals(0, count(new VirtualCallInConstructorChecker(),
                "class Other { public: virtual void g() {} };\n"
                        + "class Base { public: virtual void f() {} };\n"
                        + "class Derived : public Base {\n"
                        + "public:\n"
                        + "    Derived() { Other o; o.g(); }\n"
                        + "    void f() override {}\n"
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

    @Test
    void multipleInheritance_flagsClassWithThreeBases() {
        assertEquals(1, count(new MultipleInheritanceChecker(),
                "class A {}; class B {}; class C {}; class D : public A, public B, public C {};"));
    }

    @Test
    void multipleInheritance_silentOnAClassWithoutABaseClass() {
        assertEquals(0, count(new MultipleInheritanceChecker(),
                "class C { public: void f() { } };"));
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

    @Test
    void newOverload_flagsOverloadedOperatorNewOfAClass() {
        assertEquals(1, count(new NewOverloadChecker(),
                "class Pool {\n"
                        + "public:\n"
                        + "    static void* operator new(unsigned long size) { return nullptr; }\n"
                        + "};"));
    }

    @Test
    void newOverload_silentOnOverloadedOperatorDelete() {
        assertEquals(0, count(new NewOverloadChecker(),
                "void operator delete(void* p) { (void)p; }"));
    }

    // ─────────────────────── delete overload ───────────────────────

    @Test
    void deleteOverload_flagsGlobalOperatorDeleteWithoutTheSizedForm() {
        assertEquals(1, count(new DeleteOverloadChecker(),
                "void operator delete(void* p) { (void)p; }"));
    }

    @Test
    void deleteOverload_flagsGlobalOperatorDeleteWithoutTheUnsizedForm() {
        assertEquals(1, count(new DeleteOverloadChecker(),
                "void operator delete(void* p, std::size_t n) { (void)p; (void)n; }"));
    }

    @Test
    void deleteOverload_silentWhenBothFormsAreDefined() {
        assertEquals(0, count(new DeleteOverloadChecker(),
                "void operator delete(void* p) { (void)p; }\n"
                        + "void operator delete(void* p, std::size_t n) { (void)p; (void)n; }"));
    }

    @Test
    void deleteOverload_silentOnAnOperatorDeleteOfAClass() {
        assertEquals(0, count(new DeleteOverloadChecker(),
                "class Pool { public: static void operator delete(void* p) { (void)p; } };"));
    }

    @Test
    void deleteOverload_matchesMisraExample() throws IOException {
        String src = example("21.6.4");
        List<Finding> findings = run(new DeleteOverloadChecker(), src);
        assertEquals(1, findings.size(),
                "the file defines the global operator delete in one form only "
                        + ":: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── exception specification ───────────────────────

    @Test
    void exceptionSpec_flagsSwapThatIsNotNoexcept() {
        assertEquals(1, count(new ExceptionSpecChecker(),
                "struct S { void swap(S& other) { (void)other; } };"));
    }

    @Test
    void exceptionSpec_flagsAFreeSwapThatIsNotNoexcept() {
        assertEquals(1, count(new ExceptionSpecChecker(),
                "void swap(int& a, int& b) { (void)a; (void)b; }"));
    }

    @Test
    void exceptionSpec_silentOnANoexceptSwap() {
        assertEquals(0, count(new ExceptionSpecChecker(),
                "struct S { void swap(S& other) noexcept { (void)other; } };"));
    }

    @Test
    void exceptionSpec_silentOnAnotherMemberFunction() {
        assertEquals(0, count(new ExceptionSpecChecker(),
                "struct S { void exchange(S& other) { (void)other; } };"));
    }

    @Test
    void exceptionSpec_matchesMisraExample() throws IOException {
        String src = example("18.4.1");
        List<Finding> findings = run(new ExceptionSpecChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one swap without a noexcept specification "
                        + ":: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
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

    @Test
    void dataRace_silentWhenTwoFunctionsOnlyReadTheVariable() {
        assertEquals(0, count(new DataRaceChecker(),
                "int g_counter = 0;\n"
                        + "int first() { return g_counter; }\n"
                        + "int second() { return g_counter; }\n"));
    }

    @Test
    void dataRace_flagsEveryWriteOfAVariableThatTwoFunctionsWrite() {
        assertEquals(2, count(new DataRaceChecker(),
                "int g_counter = 0;\n"
                        + "void bump() { g_counter = g_counter + 1; }\n"
                        + "void reset() { g_counter = 0; }\n"));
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

    @Test
    void templateSpecialization_flagsExplicitSpecializationOfAFunction() {
        assertEquals(1, count(new TemplateSpecializationChecker(),
                "template<typename T> T identity(T v) { return v; }\n"
                        + "template<> int identity<int>(int v) { return v; }\n"));
    }

    @Test
    void templateSpecialization_silentOnATemplateWithANonTypeParameter() {
        assertEquals(0, count(new TemplateSpecializationChecker(),
                "template<typename T, int N> struct Fixed { T v[N]; };\n"));
    }

    // ─────────────────────── implicit copy assignment ───────────────────────

    @Test
    void implicitCopyAssignment_flagsClassThatOwnsAPointer() {
        assertEquals(1, count(new ImplicitCopyAssignmentChecker(),
                "class Holder { public: int* p; };"));
    }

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
                        + "    int* p;\n"
                        + "    Holder& operator=(const Holder& other) { return *this; }\n"
                        + "};"));
    }

    @Test
    void implicitCopyAssignment_silentOnAClassWithoutAPointer() {
        assertEquals(0, count(new ImplicitCopyAssignmentChecker(),
                "class Plain { public: int v; };"));
    }

    @Test
    void implicitCopyAssignment_silentOnAClassWithAReferenceMember() {
        assertEquals(0, count(new ImplicitCopyAssignmentChecker(),
                "class Plain { public: int& r; };"));
    }

    @Test
    void implicitCopyAssignment_matchesMisraExample() throws IOException {
        String src = example("15.0.1");
        List<Finding> findings = run(new ImplicitCopyAssignmentChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one class that owns a pointer and declares no "
                        + "copy assignment operator :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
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

    @Test
    void explicitConstructor_flagsConstructorWithAReferenceParameter() {
        assertEquals(1, count(new ExplicitConstructorChecker(),
                "class Widget { public: Widget(int& value) { (void)value; } };"));
    }

    @Test
    void explicitConstructor_silentOnConstructorWithTwoParameters() {
        assertEquals(0, count(new ExplicitConstructorChecker(),
                "class Widget { public: Widget(int a, int b) { (void)a; (void)b; } };"));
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

    @Test
    void baseDtorNotVirtual_flagsClassWithADeclaredVirtualFunction() {
        assertEquals(1, count(new BaseDtorNotVirtualChecker(),
                "class Base { public: virtual void f(); ~Base() {} };"));
    }

    @Test
    void baseDtorNotVirtual_silentOnAClassWithoutAVirtualFunction() {
        assertEquals(0, count(new BaseDtorNotVirtualChecker(),
                "class Base { public: void f() {} ~Base() {} };"));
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

    @Test
    void memberInitializerOrder_flagsInitializerBeforeALaterMember() {
        assertEquals(1, count(new MemberInitializerOrderChecker(),
                "class Triple {\n"
                        + "public:\n"
                        + "    Triple() : second(2), first(1), third(3) { }\n"
                        + "    int first;\n"
                        + "    int second;\n"
                        + "    int third;\n"
                        + "};"));
    }

    @Test
    void memberInitializerOrder_silentOnAConstructorWithOneInitializer() {
        assertEquals(0, count(new MemberInitializerOrderChecker(),
                "class Pair {\n"
                        + "public:\n"
                        + "    Pair() : first(1) { }\n"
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

    @Test
    void staticMemberInHeader_flagsStaticConstMemberDefinedInAHeader() {
        assertEquals(1, countIn("widget.h", new StaticMemberInHeaderChecker(),
                "class Widget { public: static const int count = 0; };"));
    }

    @Test
    void staticMemberInHeader_silentOnAnOrdinaryMemberDefinedInAHeader() {
        assertEquals(0, countIn("widget.h", new StaticMemberInHeaderChecker(),
                "class Widget { public: int count = 0; };"));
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

    @Test
    void newDeleteMismatch_flagsDeleteArrayOnASingleAllocation() {
        assertEquals(1, count(new NewDeleteMismatchChecker(),
                "void f() { int* p = new int(4); delete[] p; }"));
    }

    @Test
    void newDeleteMismatch_silentOnMatchingArrayAllocationAndDeallocation() {
        assertEquals(0, count(new NewDeleteMismatchChecker(),
                "void f() { int* p = new int[4]; delete[] p; }"));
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

    @Test
    void newWithoutDelete_flagsAnAllocationThatIsDiscarded() {
        assertEquals(1, count(new NewWithoutDeleteChecker(),
                "void f() { new int(4); }"));
    }

    @Test
    void newWithoutDelete_silentOnAnAllocationHeldByAnAutomaticVariable() {
        assertEquals(0, count(new NewWithoutDeleteChecker(),
                "void f() { auto holder = new int(4); (void)holder; }"));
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

    @Test
    void newInLoop_flagsAllocationInsideAWhileLoop() {
        assertEquals(1, count(new NewInLoopChecker(),
                "void f(int n) {\n"
                        + "    while (n > 0) {\n"
                        + "        int* p = new int(n);\n"
                        + "        delete p;\n"
                        + "        n--;\n"
                        + "    }\n"
                        + "}"));
    }

    @Test
    void newInLoop_silentOnAnAllocationInAFunctionTheLoopCalls() {
        assertEquals(0, count(new NewInLoopChecker(),
                "void g() { int* p = new int(1); delete p; }\n"
                        + "void f(int n) {\n"
                        + "    for (int i = 0; i < n; i++) {\n"
                        + "        g();\n"
                        + "    }\n"
                        + "}"));
    }

    // ─────────────────────── global new/delete ───────────────────────

    @Test
    void globalNewDelete_flagsGlobalOperatorDeleteWithoutTheSizedForm() {
        assertEquals(1, count(new GlobalNewDeleteChecker(),
                "void operator delete(void* p) { (void)p; }"));
    }

    @Test
    void globalNewDelete_flagsGlobalOperatorDeleteArrayWithoutTheSizedForm() {
        assertEquals(1, count(new GlobalNewDeleteChecker(),
                "void operator delete[](void* p) { (void)p; }"));
    }

    @Test
    void globalNewDelete_silentWhenBothFormsAreDefined() {
        assertEquals(0, count(new GlobalNewDeleteChecker(),
                "void operator delete(void* p) { (void)p; }\n"
                        + "void operator delete(void* p, std::size_t n) { (void)p; (void)n; }"));
    }

    @Test
    void globalNewDelete_silentOnAnOperatorDeleteOfAClass() {
        assertEquals(0, count(new GlobalNewDeleteChecker(),
                "class Pool { public: static void operator delete(void* p) { (void)p; } };"));
    }

    @Test
    void globalNewDelete_matchesMisraExample() throws IOException {
        String src = example("21.6.4");
        List<Finding> findings = run(new GlobalNewDeleteChecker(), src);
        assertEquals(1, findings.size(),
                "the file replaces the global operator delete in one form only "
                        + ":: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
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

    @Test
    void newNoExceptionSafety_flagsRawNewInAMemberFunction() {
        assertEquals(1, count(new NewNoExceptionSafetyChecker(),
                "struct Widget { void f() { int* p = new int(4); (void)p; } };"));
    }

    @Test
    void newNoExceptionSafety_silentOnARawNewAtNamespaceScope() {
        assertEquals(0, count(new NewNoExceptionSafetyChecker(),
                "int* g_pointer = new int(4);"));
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

    @Test
    void rawNewInCtor_flagsAllocationInsideAConstructorWithAParameter() {
        assertEquals(1, count(new RawNewInCtorChecker(),
                "class Widget {\n"
                        + "public:\n"
                        + "    Widget(int size) { int* p = new int(size); delete p; }\n"
                        + "};"));
    }

    @Test
    void rawNewInCtor_silentOnAllocationInsideAnOrdinaryMemberFunction() {
        assertEquals(0, count(new RawNewInCtorChecker(),
                "class Widget { public: void setup() { int* p = new int(4); delete p; } };"));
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

    @Test
    void throwFromCtor_flagsThrowInsideAConstructorWithAnInitializerList() {
        assertEquals(1, count(new ThrowFromCtorChecker(),
                "class Widget { public: Widget() : v(0) { throw 1; } int v; };"));
    }

    @Test
    void throwFromCtor_silentOnThrowInsideAnOrdinaryMemberFunction() {
        assertEquals(0, count(new ThrowFromCtorChecker(),
                "class Widget { public: void setup() { throw 1; } };"));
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

    @Test
    void throwFromDtor_flagsThrowInsideADestructorThatAlsoCalls() {
        assertEquals(1, count(new ThrowFromDtorChecker(),
                "class Widget { public: ~Widget() { cleanup(); throw 1; } };"));
    }

    @Test
    void throwFromDtor_silentOnThrowInsideAnOrdinaryMemberFunction() {
        assertEquals(0, count(new ThrowFromDtorChecker(),
                "class Widget { public: void setup() { throw 1; } };"));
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

    @Test
    void throwFromSwap_flagsThrowInsideAMemberSwapFunction() {
        assertEquals(1, count(new ThrowFromSwapChecker(),
                "class Widget {\n"
                        + "public:\n"
                        + "    void swap(Widget& other) { (void)other; throw 1; }\n"
                        + "};"));
    }

    @Test
    void throwFromSwap_silentOnThrowInsideAFunctionWhoseNameOnlyStartsWithSwap() {
        assertEquals(0, count(new ThrowFromSwapChecker(),
                "class Widget {\n"
                        + "public:\n"
                        + "    void swapWith(Widget& other) { (void)other; throw 1; }\n"
                        + "};"));
    }

    // ─────────────────────── catch-all without rethrow ───────────────────────

    @Test
    void catchAllNoRethrow_flagsTryBlockWithoutACatchAllHandler() {
        assertEquals(1, count(new CatchAllNoRethrowChecker(),
                "void f() { try { g(); } catch (MyError e) { (void)e; } }"));
    }

    @Test
    void catchAllNoRethrow_flagsTryBlockWithSeveralSpecificHandlers() {
        assertEquals(1, count(new CatchAllNoRethrowChecker(),
                "void f() { try { g(); } catch (MyError e) { (void)e; } "
                        + "catch (OtherError e) { (void)e; } }"));
    }

    @Test
    void catchAllNoRethrow_silentOnATryBlockWithACatchAllHandler() {
        assertEquals(0, count(new CatchAllNoRethrowChecker(),
                "void f() { try { g(); } catch (MyError e) { (void)e; } catch (...) { } }"));
    }

    @Test
    void catchAllNoRethrow_silentOnAFunctionWithoutATryBlock() {
        assertEquals(0, count(new CatchAllNoRethrowChecker(),
                "void f() { g(); }"));
    }

    @Test
    void catchAllNoRethrow_matchesMisraExample() throws IOException {
        String src = example("18.3.1");
        List<Finding> findings = run(new CatchAllNoRethrowChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one try block whose handlers do not catch all "
                        + ":: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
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

    @Test
    void catchByValue_flagsAnotherExceptionCaughtByValue() {
        assertEquals(1, count(new CatchByValueChecker(),
                "void f() { try { g(); } catch (OtherError e) { (void)e; } }"));
    }

    @Test
    void catchByValue_silentOnExceptionCaughtByNonConstReference() {
        assertEquals(0, count(new CatchByValueChecker(),
                "void f() { try { g(); } catch (MyError& e) { (void)e; } }"));
    }

    // ─────────────────────── member that nothing initializes ───────────────────────

    @Test
    void uninitializedMember_flagsMemberWithoutAnInitializer() {
        assertEquals(1, count(new UninitializedMemberChecker(),
                "struct S { int a; };"));
    }

    @Test
    void uninitializedMember_flagsMemberTheConstructorLeavesAlone() {
        assertEquals(1, count(new UninitializedMemberChecker(),
                "struct S { int a; int b; S() : a(0) { } };"));
    }

    @Test
    void uninitializedMember_flagsPointerMemberWithoutAnInitializer() {
        assertEquals(1, count(new UninitializedMemberChecker(),
                "struct S { int *p; };"));
    }

    @Test
    void uninitializedMember_flagsReferenceMemberWithoutAnInitializer() {
        assertEquals(1, count(new UninitializedMemberChecker(),
                "struct S { int &r; };"));
    }

    @Test
    void uninitializedMember_silentOnAMemberWithADefaultInitializer() {
        assertEquals(0, count(new UninitializedMemberChecker(),
                "struct S { int a = 0; int b = 0; };"));
    }

    @Test
    void uninitializedMember_silentWhenTheConstructorInitializesTheMember() {
        assertEquals(0, count(new UninitializedMemberChecker(),
                "struct S { int a; int b; S() : a(0), b(0) { } };"));
    }

    @Test
    void uninitializedMember_silentWhenTheConstructorAssignsTheMember() {
        assertEquals(0, count(new UninitializedMemberChecker(),
                "struct S { int a; S() { a = 0; } };"));
    }

    @Test
    void uninitializedMember_silentOnAMemberOfAClassType() {
        assertEquals(0, count(new UninitializedMemberChecker(),
                "struct Inner { int v = 0; }; struct Outer { Inner i; };"));
    }

    @Test
    void uninitializedMember_silentOnAStaticMember() {
        assertEquals(0, count(new UninitializedMemberChecker(),
                "struct S { static int s; };"));
    }

    @Test
    void uninitializedMember_silentOnAConstructorDefinedOutsideTheClass() {
        assertEquals(0, count(new UninitializedMemberChecker(),
                "struct S { int a; }; S::S() : a(0) { }"));
    }

    @Test
    void uninitializedMember_silentInACTranslationUnit() {
        IASTTranslationUnit unit = AstParser.parseC("struct S { int a; };");
        assertEquals(0, count(new UninitializedMemberChecker(), unit),
                "the clause is about a class object, and a C struct member is "
                        + "initialized where the object is created");
    }

    @Test
    void uninitializedMember_matchesMisraExample() throws IOException {
        String src = example("15.1.4");
        List<Finding> findings = run(new UninitializedMemberChecker(), src);
        assertEquals(2, findings.size(),
                "the file holds a struct with two members that nothing "
                        + "initializes :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────────── helpers ───────────────────────────

    /**
     * Assert that no finding landed on a line that the example file marks
     * as compliant.
     */
    private static void assertNoFindingOnCompliantLine(List<Finding> findings, String source) {
        String[] lines = source.split("\n", -1);
        for (Finding finding : findings) {
            SourceLocation location = finding.location();
            assertNotNull(location, "finding without a location: " + finding);
            int line = location.startLine();
            String text = line >= 1 && line <= lines.length ? lines[line - 1] : "";
            boolean nonCompliant = text.contains("Non-compliant");
            boolean compliant = text.contains("Compliant");
            if (compliant && !nonCompliant) {
                throw new AssertionError("finding on a compliant-only line " + line
                        + ": " + text.trim() + " :: " + finding.message());
            }
        }
    }

    /** The messages of the findings, for a failure message. */
    private static String messages(List<Finding> findings) {
        StringBuilder sb = new StringBuilder();
        for (Finding finding : findings) {
            sb.append('[').append(finding.message()).append("] ");
        }
        return sb.toString().trim();
    }

    /**
     * Runs a rule over a snippet that is parsed under a given file name, for
     * the rules that depend on the name of the file the snippet came from.
     */
    private static int countIn(String fileName, AstChecker rule, String source) {
        IASTTranslationUnit unit = AstParser.parse(source, true, List.of(), fileName);
        return count(rule, unit);
    }
}
