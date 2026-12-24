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

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.tac.ir.SourceLocation;

/**
 * Tests for the class rules.
 *
 * <p>Every rule gets a positive test - a snippet that must produce exactly
 * one finding - and a negative test - a structurally similar snippet that
 * must produce none. The negative test is the one that matters: a rule
 * that reports every node of its type would pass the positive test.</p>
 *
 * <p>The rules that a MISRA C++:2023 example file covers are checked
 * against that file as well. The example files mark the non-compliant
 * instances with a "Non-compliant" comment and the compliant ones with a
 * "Compliant" comment; no finding may land on a line that is marked
 * compliant only.</p>
 *
 * <p>Four example files do not show the construct their rule looks for, so
 * the count the rule produces there is zero rather than the number of
 * non-compliant instances of the file. Each of those tests says so.</p>
 */
class ClassRulesTest {

    /** The directory that holds the MISRA C++:2023 example files. */
    private static final Path EXAMPLES = Paths.get(
            "D:\\work\\workspace\\idea\\engine\\Fathom",
            "fathom-rules", "docs", "misra-cpp-2023", "testcases");

    private static String example(String section) throws IOException {
        return Files.readString(EXAMPLES.resolve(section + ".cpp"));
    }

    // ─────────────────────── public data member ───────────────────────

    @Test
    void publicDataMember_flagsPublicMemberOfAMixedClass() {
        assertEquals(1, count(new PublicDataMemberChecker(),
                "class C { public: int a; private: int b; };"));
    }

    @Test
    void publicDataMember_silentOnAClassWithOneAccessLevel() {
        assertEquals(0, count(new PublicDataMemberChecker(),
                "class C { public: int a; int b; }; class D { int a; int b; };"));
    }

    @Test
    void publicDataMember_silentOnAPublicMethodBesideAPrivateMember() {
        assertEquals(0, count(new PublicDataMemberChecker(),
                "class C { public: int get() const { return 1; } private: int b; };"));
    }

    @Test
    void publicDataMember_matchesMisraExample() throws IOException {
        String src = example("14.1.1");
        List<Finding> findings = run(new PublicDataMemberChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one class that mixes public and private data "
                        + "members :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── protected data member ───────────────────────

    @Test
    void protectedDataMember_flagsProtectedMemberOfAMixedClass() {
        assertEquals(1, count(new ProtectedDataMemberChecker(),
                "class C { protected: int a; private: int b; };"));
    }

    @Test
    void protectedDataMember_silentOnAClassWithOneAccessLevel() {
        assertEquals(0, count(new ProtectedDataMemberChecker(),
                "class C { protected: int a; int b; }; class D { int a; };"));
    }

    @Test
    void protectedDataMember_flagsProtectedMemberBesideAPublicMember() {
        assertEquals(1, count(new ProtectedDataMemberChecker(),
                "class C { protected: int a; public: int b; };"));
    }

    @Test
    void protectedDataMember_matchesMisraExample() throws IOException {
        String src = example("14.1.1");
        List<Finding> findings = run(new ProtectedDataMemberChecker(), src);
        assertEquals(0, findings.size(),
                "the file holds no protected data member: its one non-compliant "
                        + "instance is a class that mixes public and private data "
                        + "members, and the protected rule does not see it :: "
                        + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── friend class declaration ───────────────────────

    @Test
    void friendClassDeclaration_flagsFriendClass() {
        assertEquals(1, count(new FriendClassDeclarationChecker(),
                "class A { friend class B; };"));
    }

    @Test
    void friendClassDeclaration_silentOnFriendFunction() {
        assertEquals(0, count(new FriendClassDeclarationChecker(),
                "class A { friend void helper(); };"));
    }

    @Test
    void friendClassDeclaration_flagsFriendStruct() {
        assertEquals(1, count(new FriendClassDeclarationChecker(),
                "class A { friend struct B; };"));
    }

    @Test
    void friendClassDeclaration_silentOnAFriendFunctionDefinition() {
        assertEquals(0, count(new FriendClassDeclarationChecker(),
                "class A { friend void helper() { } };"));
    }

    // ─────────────────────── mutable data member ───────────────────────

    @Test
    void mutableDataMember_flagsMutableMember() {
        assertEquals(1, count(new MutableDataMemberChecker(),
                "struct S { mutable int count; };"));
    }

    @Test
    void mutableDataMember_silentOnOrdinaryMember() {
        assertEquals(0, count(new MutableDataMemberChecker(),
                "struct S { int count; };"));
    }

    @Test
    void mutableDataMember_flagsMutableMemberOfAClass() {
        assertEquals(1, count(new MutableDataMemberChecker(),
                "class C { public: mutable int cache; };"));
    }

    @Test
    void mutableDataMember_silentOnAMutableLocal() {
        assertEquals(0, count(new MutableDataMemberChecker(),
                "void f() { mutable int counter = 0; (void)counter; }"));
    }

    // ─────────────────────── virtual base class ───────────────────────

    @Test
    void virtualBaseClass_flagsVirtualBase() {
        assertEquals(1, count(new VirtualBaseClassChecker(),
                "struct A {}; struct B : virtual A {};"));
    }

    @Test
    void virtualBaseClass_silentOnOrdinaryBase() {
        assertEquals(0, count(new VirtualBaseClassChecker(),
                "struct A {}; struct B : A {};"));
    }

    @Test
    void virtualBaseClass_silentOnAPolymorphicBaseThatIsNotVirtual() {
        assertEquals(0, count(new VirtualBaseClassChecker(),
                "struct A { virtual void f(); }; struct B : A {};"));
    }

    @Test
    void virtualBaseClass_matchesMisraExample() throws IOException {
        String src = example("13.1.1");
        List<Finding> findings = run(new VirtualBaseClassChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one virtual base class :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── virtual destructor in a final class ───────────────────────

    @Test
    void virtualDtorInFinalClass_flagsVirtualDestructorOfAFinalClass() {
        assertEquals(1, count(new VirtualDtorInFinalClassChecker(),
                "struct F final { virtual ~F() {} };"));
    }

    @Test
    void virtualDtorInFinalClass_silentOnNonFinalClassAndPlainDestructor() {
        assertEquals(0, count(new VirtualDtorInFinalClassChecker(),
                "struct F { virtual ~F() {} }; struct G final { ~G() {} };"));
    }

    @Test
    void virtualDtorInFinalClass_flagsVirtualDestructorOfAFinalClassWithAPublicSection() {
        assertEquals(1, count(new VirtualDtorInFinalClassChecker(),
                "class C final { public: virtual ~C() {} };"));
    }

    @Test
    void virtualDtorInFinalClass_silentOnAPlainDestructorOfAFinalClass() {
        assertEquals(0, count(new VirtualDtorInFinalClassChecker(),
                "struct F final { ~F() {} };"));
    }

    // ─────────────────────── virtual function hiding ───────────────────────

    @Test
    void virtualFunctionHiding_flagsHiddenFunction() {
        assertEquals(1, count(new VirtualFunctionHidingChecker(),
                "struct Base { void process(); }; struct Derived : Base { void process(int); };"));
    }

    @Test
    void virtualFunctionHiding_silentOnAnOverride() {
        assertEquals(0, count(new VirtualFunctionHidingChecker(),
                "struct Base { virtual void process(); }; "
                        + "struct Derived : Base { void process() override; };"));
    }

    @Test
    void virtualFunctionHiding_silentOnADerivedFunctionOfAnotherName() {
        assertEquals(0, count(new VirtualFunctionHidingChecker(),
                "struct Base { void process(); }; "
                        + "struct Derived : Base { void other(); };"));
    }

    @Test
    void virtualFunctionHiding_reportsTheMemberThatConceals() {
        List<Finding> findings = run(new VirtualFunctionHidingChecker(),
                "struct Base { void process(); };\n"
                        + "struct Derived : Base { void process(int); };");
        assertEquals(1, findings.size(), ":: " + messages(findings));
        assertFindingOnLine(findings, 2,
                "the member that conceals is on the second line, not on the "
                        + "line the derived class is declared on");
    }

    @Test
    void virtualFunctionHiding_matchesMisraExample() throws IOException {
        String src = example("6.4.2");
        List<Finding> findings = run(new VirtualFunctionHidingChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one derived class that conceals an inherited "
                        + "function :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
        assertFindingOnLine(findings, lineOf(src, "void process(int32_t x);"),
                "the finding sits on the member that conceals");
    }

    // ─────────────────────── override without the keyword ───────────────────────

    @Test
    void overrideWithoutKeyword_flagsSilentOverride() {
        assertEquals(1, count(new OverrideWithoutKeywordChecker(),
                "struct Base { virtual void f(); }; struct Bad : Base { void f(); };"));
    }

    @Test
    void overrideWithoutKeyword_silentOnAnOverride() {
        assertEquals(0, count(new OverrideWithoutKeywordChecker(),
                "struct Base { virtual void f(); }; struct Good : Base { void f() override; };"));
    }

    @Test
    void overrideWithoutKeyword_silentOnAnotherDerivedFunction() {
        assertEquals(0, count(new OverrideWithoutKeywordChecker(),
                "struct Base { virtual void f(); }; struct Other : Base { void g(); };"));
    }

    @Test
    void overrideWithoutKeyword_matchesMisraExample() throws IOException {
        String src = example("13.3.1");
        List<Finding> findings = run(new OverrideWithoutKeywordChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one member function that overrides a virtual "
                        + "function without the override keyword :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── final method in a non-final class ───────────────────────

    @Test
    void finalMethodInNonFinalClass_flagsFinalMethod() {
        assertEquals(1, count(new FinalMethodInNonFinalClassChecker(),
                "struct S { void g() final; };"));
    }

    @Test
    void finalMethodInNonFinalClass_silentOnAFinalClass() {
        assertEquals(0, count(new FinalMethodInNonFinalClassChecker(),
                "struct S final { void g() final; };"));
    }

    @Test
    void finalMethodInNonFinalClass_silentOnAPlainMethod() {
        assertEquals(0, count(new FinalMethodInNonFinalClassChecker(),
                "struct S { void g(); };"));
    }

    @Test
    void finalMethodInNonFinalClass_matchesMisraExample() throws IOException {
        String src = example("13.3.1");
        List<Finding> findings = run(new FinalMethodInNonFinalClassChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one final method in a class that is not final :: "
                        + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── protected access ───────────────────────

    @Test
    void protectedAccess_flagsAccessFromOutsideTheHierarchy() {
        assertEquals(1, count(new ProtectedAccessChecker(),
                "class C { protected: int a; }; void use(C& c) { int x = c.a; }"));
    }

    @Test
    void protectedAccess_silentOnAccessInsideTheClass() {
        assertEquals(0, count(new ProtectedAccessChecker(),
                "class C { protected: int a; int get() const { return a; } };"));
    }

    @Test
    void protectedAccess_flagsAccessThroughAPointer() {
        assertEquals(1, count(new ProtectedAccessChecker(),
                "class C { protected: int a; }; void use(C* c) { int x = c->a; }"));
    }

    @Test
    void protectedAccess_matchesMisraExample() throws IOException {
        String src = example("14.1.1");
        List<Finding> findings = run(new ProtectedAccessChecker(), src);
        assertEquals(0, findings.size(),
                "the file holds no access to a protected member at all: it "
                        + "declares data members only :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── copy constructor without copy assignment ───────────────────────

    @Test
    void copyCtorWithoutCopyAssign_flagsMissingCopyAssignment() {
        assertEquals(1, count(new CopyCtorWithoutCopyAssignChecker(),
                "struct S { S(const S& other); };"));
    }

    @Test
    void copyCtorWithoutCopyAssign_silentOnTheCompleteSet() {
        assertEquals(0, count(new CopyCtorWithoutCopyAssignChecker(),
                "struct S { S(const S& other); S& operator=(const S& other); };"));
    }

    @Test
    void copyCtorWithoutCopyAssign_flagsCopyConstructorBesideAnotherMember() {
        assertEquals(1, count(new CopyCtorWithoutCopyAssignChecker(),
                "class C { public: C(const C& other); void copyFrom(const C& other); };"));
    }

    @Test
    void copyCtorWithoutCopyAssign_matchesMisraExample() throws IOException {
        String src = example("15.0.1");
        List<Finding> findings = run(new CopyCtorWithoutCopyAssignChecker(), src);
        assertEquals(0, findings.size(),
                "the file shows the rule of three: the one class that declares "
                        + "a copy constructor declares a copy assignment "
                        + "operator as well, and the other class declares "
                        + "neither :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── copy assignment without copy constructor ───────────────────────

    @Test
    void copyAssignWithoutCopyCtor_flagsMissingCopyConstructor() {
        assertEquals(1, count(new CopyAssignWithoutCopyCtorChecker(),
                "struct S { S& operator=(const S& other); };"));
    }

    @Test
    void copyAssignWithoutCopyCtor_silentOnTheCompleteSet() {
        assertEquals(0, count(new CopyAssignWithoutCopyCtorChecker(),
                "struct S { S(const S& other); S& operator=(const S& other); };"));
    }

    @Test
    void copyAssignWithoutCopyCtor_flagsCopyAssignmentBesideAnotherMember() {
        assertEquals(1, count(new CopyAssignWithoutCopyCtorChecker(),
                "class C { public: C& operator=(const C& other); void copyFrom(const C& other); };"));
    }

    @Test
    void copyAssignWithoutCopyCtor_matchesMisraExample() throws IOException {
        String src = example("15.0.1");
        List<Finding> findings = run(new CopyAssignWithoutCopyCtorChecker(), src);
        assertEquals(0, findings.size(),
                "the file shows the rule of three: the one class that declares "
                        + "a copy assignment operator declares a copy "
                        + "constructor as well, and the other class declares "
                        + "neither :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── destructor in a class without virtual functions ───────────────────────

    @Test
    void dtorNonPolymorphic_flagsNonVirtualDestructorOfAPolymorphicClass() {
        assertEquals(1, count(new DtorNonPolymorphicChecker(),
                "struct S { virtual void f(); ~S(); };"));
    }

    @Test
    void dtorNonPolymorphic_silentOnAVirtualDestructorAndOnANonPolymorphicClass() {
        assertEquals(0, count(new DtorNonPolymorphicChecker(),
                "struct S { virtual void f(); virtual ~S(); }; struct T { ~T(); };"));
    }

    @Test
    void dtorNonPolymorphic_flagsNonVirtualDestructorDefinedInTheClass() {
        assertEquals(1, count(new DtorNonPolymorphicChecker(),
                "struct S { virtual void f(); ~S() {} };"));
    }

    @Test
    void dtorNonPolymorphic_matchesMisraExample() throws IOException {
        String src = example("15.0.1");
        List<Finding> findings = run(new DtorNonPolymorphicChecker(), src);
        assertEquals(0, findings.size(),
                "the file holds no polymorphic class: the class with a "
                        + "destructor has no virtual function, so its "
                        + "destructor cannot be reached through a base handle "
                        + ":: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── destructor in a union-like class ───────────────────────

    @Test
    void dtorUnionLike_flagsTheUnionKeyword() {
        assertEquals(1, count(new DtorUnionLikeChecker(),
                "union U { int i; float f; };"));
    }

    @Test
    void dtorUnionLike_flagsAUnionDeclaredInsideAClass() {
        assertEquals(1, count(new DtorUnionLikeChecker(),
                "struct S { union U { int i; }; int v; };"));
    }

    @Test
    void dtorUnionLike_silentOnAnOrdinaryClass() {
        assertEquals(0, count(new DtorUnionLikeChecker(),
                "struct S { int i; float f; };"));
    }

    @Test
    void dtorUnionLike_silentOnAClassWithAMemberOfAnotherClass() {
        assertEquals(0, count(new DtorUnionLikeChecker(),
                "class C { public: S s; };"));
    }

    @Test
    void dtorUnionLike_matchesMisraExample() throws IOException {
        String src = example("12.3.1");
        List<Finding> findings = run(new DtorUnionLikeChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one union, and the union keyword shall not be "
                        + "used :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── throwing move ───────────────────────

    @Test
    void throwingMove_flagsCopyAssignmentByValue() {
        assertEquals(1, count(new ThrowingMoveChecker(),
                "struct S { S& operator=(S other) { return *this; } };"));
    }

    @Test
    void throwingMove_silentOnAssignmentByConstReference() {
        assertEquals(0, count(new ThrowingMoveChecker(),
                "struct S { S& operator=(const S& other) { return *this; } };"));
    }

    @Test
    void throwingMove_silentOnANoexceptMoveAssignment() {
        assertEquals(0, count(new ThrowingMoveChecker(),
                "struct S { S& operator=(S&& other) noexcept { return *this; } };"));
    }

    @Test
    void throwingMove_matchesMisraExample() throws IOException {
        String src = example("15.0.2");
        List<Finding> findings = run(new ThrowingMoveChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one copy assignment that takes its argument by "
                        + "value, so the copy it makes can throw :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── throwing destructor ───────────────────────

    @Test
    void throwingDtor_flagsDestructorThatThrows() {
        assertEquals(1, count(new ThrowingDtorChecker(),
                "struct S { ~S() { throw 1; } };"));
    }

    @Test
    void throwingDtor_silentOnDestructorThatDoesNotThrow() {
        assertEquals(0, count(new ThrowingDtorChecker(),
                "struct S { ~S() { } };"));
    }

    @Test
    void throwingDtor_flagsDestructorThatThrowsInsideATryBlock() {
        assertEquals(1, count(new ThrowingDtorChecker(),
                "struct S { ~S() { try { throw 1; } catch (...) { } } };"));
    }

    @Test
    void throwingDtor_matchesMisraExample() throws IOException {
        String src = example("18.5.1");
        List<Finding> findings = run(new ThrowingDtorChecker(), src);
        assertEquals(0, findings.size(),
                "the file holds a noexcept function that throws, but it is a "
                        + "free function and not a destructor :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── default constructor in a destructor ───────────────────────

    @Test
    void defaultCtorInDtor_flagsSelfConstruction() {
        assertEquals(1, count(new DefaultCtorInDtorChecker(),
                "struct S { ~S() { S tmp; } };"));
    }

    @Test
    void defaultCtorInDtor_silentOnAnOrdinaryLocal() {
        assertEquals(0, count(new DefaultCtorInDtorChecker(),
                "struct S { ~S() { int tmp = 0; } };"));
    }

    @Test
    void defaultCtorInDtor_flagsSelfConstructionWithBraces() {
        assertEquals(1, count(new DefaultCtorInDtorChecker(),
                "struct S { ~S() { S tmp{}; } };"));
    }

    @Test
    void defaultCtorInDtor_silentOnALocalOfAnotherClass() {
        assertEquals(0, count(new DefaultCtorInDtorChecker(),
                "struct T { int v; }; struct S { ~S() { T tmp; (void)tmp; } };"));
    }

    // ─────────────────────── side effect in a special member function ───────────────────────

    @Test
    void specialMemfnSideEffect_flagsCallOutsideTheClass() {
        assertEquals(1, count(new SpecialMemfnSideEffectChecker(),
                "struct S { S() { helper(); } };"));
    }

    @Test
    void specialMemfnSideEffect_silentOnACallToAMemberOfTheClass() {
        assertEquals(0, count(new SpecialMemfnSideEffectChecker(),
                "struct S { S() { helper(); } void helper() {} };"));
    }

    @Test
    void specialMemfnSideEffect_flagsCallOutsideTheClassFromADestructor() {
        assertEquals(1, count(new SpecialMemfnSideEffectChecker(),
                "struct S { ~S() { release(); } };"));
    }

    @Test
    void specialMemfnSideEffect_matchesMisraExample() throws IOException {
        String src = example("15.0.1");
        List<Finding> findings = run(new SpecialMemfnSideEffectChecker(), src);
        assertEquals(0, findings.size(),
                "the special member functions of the file only touch the "
                        + "members of their own object: they allocate, copy and "
                        + "release, and they call nothing outside the class "
                        + ":: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── single method class ───────────────────────

    @Test
    void singleMethodClass_flagsClassWithOneMethod() {
        assertEquals(1, count(new SingleMethodClassChecker(),
                "struct S { int f() const { return 1; } };"));
    }

    @Test
    void singleMethodClass_silentOnAClassWithMoreThanOneMethod() {
        assertEquals(0, count(new SingleMethodClassChecker(),
                "struct S { int f() const { return 1; } int g() const { return 2; } };"));
    }

    @Test
    void singleMethodClass_flagsClassWithOneMethodAndNothingElse() {
        assertEquals(1, count(new SingleMethodClassChecker(),
                "class C { public: void run() { } };"));
    }

    @Test
    void singleMethodClass_silentOnAClassWithOneMethodAndADataMember() {
        assertEquals(0, count(new SingleMethodClassChecker(),
                "struct S { int f() const { return 1; } int v; };"));
    }

    // ─────────────────────── virtual function in a final class ───────────────────────

    @Test
    void virtualInFinalClass_flagsVirtualFunctionOfAFinalClass() {
        assertEquals(1, count(new VirtualInFinalClassChecker(),
                "struct F final { virtual void f(); };"));
    }

    @Test
    void virtualInFinalClass_silentOnANonFinalClass() {
        assertEquals(0, count(new VirtualInFinalClassChecker(),
                "struct F { virtual void f(); };"));
    }

    @Test
    void virtualInFinalClass_flagsVirtualFunctionOfAFinalClassWithABody() {
        assertEquals(1, count(new VirtualInFinalClassChecker(),
                "class C final { public: virtual void f() { } };"));
    }

    @Test
    void virtualInFinalClass_matchesMisraExample() throws IOException {
        String src = example("13.3.1");
        List<Finding> findings = run(new VirtualInFinalClassChecker(), src);
        assertEquals(0, findings.size(),
                "the file holds no final class, so it holds no virtual function "
                        + "in a final class either :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── operator overloading on a built-in type ───────────────────────

    @Test
    void overloadBuiltin_flagsOperatorWithABuiltinParameter() {
        assertEquals(1, count(new OverloadBuiltinTypesChecker(),
                "struct S { S operator+(int n) const; };"));
    }

    @Test
    void overloadBuiltin_silentOnOperatorBetweenClassTypes() {
        assertEquals(0, count(new OverloadBuiltinTypesChecker(),
                "struct S { S operator+(const S& o) const; };"));
    }

    @Test
    void overloadBuiltin_flagsOperatorWithAnotherBuiltinParameter() {
        assertEquals(1, count(new OverloadBuiltinTypesChecker(),
                "struct S { S operator-(double d) const; };"));
    }

    @Test
    void overloadBuiltin_silentOnOperatorWithAnotherClassType() {
        assertEquals(0, count(new OverloadBuiltinTypesChecker(),
                "struct T { int v; }; struct S { S operator+(const T& o) const; };"));
    }

    // ─────────────────────── conversion to bool ───────────────────────

    @Test
    void conversionToBool_flagsConversionOperator() {
        assertEquals(1, count(new ConversionToBoolChecker(),
                "struct S { operator bool() const { return true; } };"));
    }

    @Test
    void conversionToBool_silentOnConversionToAnotherType() {
        assertEquals(0, count(new ConversionToBoolChecker(),
                "struct S { operator int() const { return 1; } };"));
    }

    @Test
    void conversionToBool_flagsConversionOperatorOfAClass() {
        assertEquals(1, count(new ConversionToBoolChecker(),
                "class C { public: operator bool() const { return true; } };"));
    }

    @Test
    void conversionToBool_matchesMisraExample() throws IOException {
        String src = example("7.0.2");
        List<Finding> findings = run(new ConversionToBoolChecker(), src);
        assertEquals(0, findings.size(),
                "the file holds an implicit conversion to bool, not a "
                        + "conversion operator: the rule reports the operator, "
                        + "and the file has none :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── logical operator overloading ───────────────────────

    @Test
    void logicalOperatorOverload_flagsLogicalAnd() {
        assertEquals(1, count(new LogicalOperatorOverloadChecker(),
                "struct S { bool operator&&(const S& o) const { return true; } };"));
    }

    @Test
    void logicalOperatorOverload_silentOnAnotherOperator() {
        assertEquals(0, count(new LogicalOperatorOverloadChecker(),
                "struct S { bool operator+(const S& o) const { return true; } };"));
    }

    @Test
    void logicalOperatorOverload_silentOnTheBitwiseAnd() {
        assertEquals(0, count(new LogicalOperatorOverloadChecker(),
                "struct S { bool operator&(const S& o) const { return true; } };"));
    }

    @Test
    void logicalOperatorOverload_matchesMisraExample() throws IOException {
        String src = example("16.5.1");
        List<Finding> findings = run(new LogicalOperatorOverloadChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one overload of operator&& :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── overload of the logical operators ───────────────────────

    @Test
    void overloadLogical_flagsLogicalOr() {
        assertEquals(1, count(new OverloadLogicalChecker(),
                "struct S { bool operator||(const S& o) const { return true; } };"));
    }

    @Test
    void overloadLogical_silentOnAnotherOperator() {
        assertEquals(0, count(new OverloadLogicalChecker(),
                "struct S { bool operator+(const S& o) const { return true; } };"));
    }

    @Test
    void overloadLogical_silentOnTheBitwiseExclusiveOr() {
        assertEquals(0, count(new OverloadLogicalChecker(),
                "struct S { bool operator^(const S& o) const { return true; } };"));
    }

    @Test
    void overloadLogical_matchesMisraExample() throws IOException {
        String src = example("16.5.1");
        List<Finding> findings = run(new OverloadLogicalChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one overload of operator&& :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── operator overloading on a pointer type ───────────────────────

    @Test
    void pointerOperatorOverload_flagsOperatorWithAPointerParameter() {
        assertEquals(1, count(new PointerOperatorOverloadChecker(),
                "struct S { S operator+(int* p) const; };"));
    }

    @Test
    void pointerOperatorOverload_silentOnOperatorBetweenClassTypes() {
        assertEquals(0, count(new PointerOperatorOverloadChecker(),
                "struct S { S operator+(const S& o) const; };"));
    }

    @Test
    void pointerOperatorOverload_flagsAnotherOperatorWithAPointerParameter() {
        assertEquals(1, count(new PointerOperatorOverloadChecker(),
                "struct S { S operator-(int* p) const; };"));
    }

    @Test
    void pointerOperatorOverload_silentOnOperatorWithoutAPointerParameter() {
        assertEquals(0, count(new PointerOperatorOverloadChecker(),
                "struct S { S operator+(double d) const; };"));
    }

    // ─────────────────────── helpers ───────────────────────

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

    /**
     * Assert that a finding landed on the given line.
     *
     * <p>The line is where the construct the rule reports is, not where the
     * construct that holds it starts.</p>
     */
    private static void assertFindingOnLine(List<Finding> findings, int line, String what) {
        assertEquals(1, findings.size(), what + " :: " + messages(findings));
        Finding finding = findings.get(0);
        SourceLocation location = finding.location();
        assertNotNull(location, "finding without a location: " + finding);
        assertEquals(line, location.startLine(),
                what + " :: " + messages(findings));
    }

    /** The line that holds the given text, counting from one, or {@code -1}. */
    private static int lineOf(String source, String needle) {
        String[] lines = source.split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            if (lines[i].contains(needle)) return i + 1;
        }
        return -1;
    }

    /** The messages of the findings, for a failure message. */
    private static String messages(List<Finding> findings) {
        StringBuilder sb = new StringBuilder();
        for (Finding finding : findings) {
            sb.append('[').append(finding.message()).append("] ");
        }
        return sb.toString().trim();
    }
}
