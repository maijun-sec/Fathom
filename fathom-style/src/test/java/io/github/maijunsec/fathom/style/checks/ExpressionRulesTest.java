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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.style.ast.AstChecker;

/**
 * Tests for the expression and conversion rules.
 *
 * <p>Every rule gets one positive case - a snippet the rule has to report -
 * and one negative case - a snippet the rule has to leave alone. The
 * negative case matters as much as the positive one: a rule that fires on
 * every node of its kind passes the positive case and fails the
 * negative one.</p>
 */
class ExpressionRulesTest {

    // ─────────────────────────── conversions ───────────────────────────

    @Test
    @DisplayName("implicit-narrowing flags a double initialised into an int")
    void implicitNarrowing_flags() {
        assertEquals(1, count(new ImplicitNarrowingConversionChecker(), """
                void f() {
                    int i = 3.5;
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("implicit-narrowing silent when no value is narrowed")
    void implicitNarrowing_silent() {
        assertEquals(0, count(new ImplicitNarrowingConversionChecker(), """
                void f() {
                    int i = 3;
                    double d = 2.5;
                    (void)i;
                    (void)d;
                }
                """));
    }

    @Test
    @DisplayName("implicit-narrowing flags a narrowing assignment")
    void implicitNarrowing_flagsNarrowingAssignment() {
        assertEquals(1, count(new ImplicitNarrowingConversionChecker(), """
                void f() {
                    int i = 0;
                    i = 3.5;
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("implicit-narrowing silent on an assignment that fits")
    void implicitNarrowing_silentOnAFittingAssignment() {
        assertEquals(0, count(new ImplicitNarrowingConversionChecker(), """
                void f() {
                    int i = 0;
                    i = 3;
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("implicit-narrowing flags a narrowing returned value")
    void implicitNarrowing_flagsNarrowingReturn() {
        assertEquals(1, count(new ImplicitNarrowingConversionChecker(), """
                int f() {
                    return 3.5;
                }
                """));
    }

    @Test
    @DisplayName("implicit-narrowing silent on a returned value that fits")
    void implicitNarrowing_silentOnAFittingReturn() {
        assertEquals(0, count(new ImplicitNarrowingConversionChecker(), """
                int f() {
                    return 3;
                }
                """));
    }

    @Test
    @DisplayName("implicit-integral flags a signed to unsigned conversion")
    void implicitIntegral_flags() {
        assertEquals(1, count(new ImplicitIntegralConversionChecker(), """
                void f(unsigned u) {
                    int i = u;
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("implicit-integral silent when the signedness matches")
    void implicitIntegral_silent() {
        assertEquals(0, count(new ImplicitIntegralConversionChecker(), """
                void f(int i) {
                    int j = i;
                    (void)j;
                }
                """));
    }

    @Test
    @DisplayName("implicit-integral flags a signedness change in an assignment")
    void implicitIntegral_flagsASignednessChangeInAnAssignment() {
        assertEquals(1, count(new ImplicitIntegralConversionChecker(), """
                void f(int i, unsigned u) {
                    u = i;
                    (void)u;
                }
                """));
    }

    @Test
    @DisplayName("implicit-integral silent on an assignment that keeps the signedness")
    void implicitIntegral_silentOnAnAssignmentThatKeepsTheSignedness() {
        assertEquals(0, count(new ImplicitIntegralConversionChecker(), """
                void f(int i, int j) {
                    j = i;
                    (void)j;
                }
                """));
    }

    @Test
    @DisplayName("implicit-integral flags a signedness change in an argument")
    void implicitIntegral_flagsASignednessChangeInAnArgument() {
        assertEquals(1, count(new ImplicitIntegralConversionChecker(), """
                void g(unsigned);
                void f(int i) {
                    g(i);
                }
                """));
    }

    @Test
    @DisplayName("implicit-integral silent on an argument that keeps the signedness")
    void implicitIntegral_silentOnAnArgumentThatKeepsTheSignedness() {
        assertEquals(0, count(new ImplicitIntegralConversionChecker(), """
                void g(int);
                void f(int i) {
                    g(i);
                }
                """));
    }

    @Test
    @DisplayName("implicit-floating flags a double assigned to a float")
    void implicitFloating_flags() {
        assertEquals(1, count(new ImplicitFloatingConversionChecker(), """
                void f(double d) {
                    float x = d;
                    (void)x;
                }
                """));
    }

    @Test
    @DisplayName("implicit-floating silent when the floating types match")
    void implicitFloating_silent() {
        assertEquals(0, count(new ImplicitFloatingConversionChecker(), """
                void f(float x) {
                    float y = x;
                    (void)y;
                }
                """));
    }

    @Test
    @DisplayName("implicit-floating flags a double passed to a float parameter")
    void implicitFloating_flagsADoubleArgumentForAFloatParameter() {
        assertEquals(1, count(new ImplicitFloatingConversionChecker(), """
                void g(float);
                void f(double d) {
                    g(d);
                }
                """));
    }

    @Test
    @DisplayName("implicit-floating silent on a double passed to a double parameter")
    void implicitFloating_silentOnADoubleArgumentForADoubleParameter() {
        assertEquals(0, count(new ImplicitFloatingConversionChecker(), """
                void g(double);
                void f(double d) {
                    g(d);
                }
                """));
    }

    @Test
    @DisplayName("implicit-floating flags a double returned as a float")
    void implicitFloating_flagsADoubleReturnedAsAFloat() {
        assertEquals(1, count(new ImplicitFloatingConversionChecker(), """
                float f(double d) {
                    return d;
                }
                """));
    }

    @Test
    @DisplayName("implicit-floating silent on a float returned as a float")
    void implicitFloating_silentOnAFloatReturnedAsAFloat() {
        assertEquals(0, count(new ImplicitFloatingConversionChecker(), """
                float f(float x) {
                    return x;
                }
                """));
    }

    @Test
    @DisplayName("implicit-bool flags an int used as a condition")
    void implicitBool_flags() {
        assertEquals(1, count(new ImplicitBoolConversionChecker(), """
                void f(int x) {
                    if (!x) { }
                }
                """));
    }

    @Test
    @DisplayName("implicit-bool silent when the value already is a bool")
    void implicitBool_silent() {
        assertEquals(0, count(new ImplicitBoolConversionChecker(), """
                void f(bool x) {
                    if (!x) { }
                }
                """));
    }

    @Test
    @DisplayName("implicit-bool flags an int in a while condition")
    void implicitBool_flagsAnIntWhileCondition() {
        assertEquals(1, count(new ImplicitBoolConversionChecker(), """
                void f(int x) {
                    while (x) { }
                }
                """));
    }

    @Test
    @DisplayName("implicit-bool silent on a bool in a while condition")
    void implicitBool_silentOnABoolWhileCondition() {
        assertEquals(0, count(new ImplicitBoolConversionChecker(), """
                void f(bool x) {
                    while (x) { }
                }
                """));
    }

    @Test
    @DisplayName("implicit-bool flags an int operand of a conjunction")
    void implicitBool_flagsAnIntOperandOfAConjunction() {
        assertEquals(1, count(new ImplicitBoolConversionChecker(), """
                void f(int a, bool b) {
                    bool r = a && b;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("implicit-bool silent on bool operands of a conjunction")
    void implicitBool_silentOnBoolOperandsOfAConjunction() {
        assertEquals(0, count(new ImplicitBoolConversionChecker(), """
                void f(bool a, bool b) {
                    bool r = a && b;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("implicit-pointer flags an integer used as a pointer")
    void implicitPointer_flags() {
        assertEquals(1, count(new ImplicitPointerConversionChecker(), """
                void f() {
                    int* p = 5;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("implicit-pointer silent for a pointer and for the null constant")
    void implicitPointer_silent() {
        assertEquals(0, count(new ImplicitPointerConversionChecker(), """
                void f() {
                    int* p = 0;
                    int* q = p;
                    (void)q;
                }
                """));
    }

    @Test
    @DisplayName("implicit-pointer flags an integer assigned to a pointer")
    void implicitPointer_flagsAnIntegerAssignedToAPointer() {
        assertEquals(1, count(new ImplicitPointerConversionChecker(), """
                void f(int* p) {
                    p = 5;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("implicit-pointer silent on the null constant assigned to a pointer")
    void implicitPointer_silentOnTheNullConstantAssignedToAPointer() {
        assertEquals(0, count(new ImplicitPointerConversionChecker(), """
                void f(int* p) {
                    p = 0;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("implicit-pointer flags an integer returned as a pointer")
    void implicitPointer_flagsAnIntegerReturnedAsAPointer() {
        assertEquals(1, count(new ImplicitPointerConversionChecker(), """
                int* f() {
                    return 5;
                }
                """));
    }

    @Test
    @DisplayName("implicit-pointer silent on the null constant returned as a pointer")
    void implicitPointer_silentOnTheNullConstantReturnedAsAPointer() {
        assertEquals(0, count(new ImplicitPointerConversionChecker(), """
                int* f() {
                    return 0;
                }
                """));
    }

    @Test
    @DisplayName("implicit-pointer flags an integer passed to a pointer parameter")
    void implicitPointer_flagsAnIntegerPassedToAPointerParameter() {
        assertEquals(1, count(new ImplicitPointerConversionChecker(), """
                void g(int*);
                void f() {
                    g(5);
                }
                """));
    }

    @Test
    @DisplayName("implicit-pointer silent for a pointer passed to a pointer parameter")
    void implicitPointer_silentForAPointerPassedToAPointerParameter() {
        assertEquals(0, count(new ImplicitPointerConversionChecker(), """
                void g(int*);
                void f(int* p) {
                    g(p);
                }
                """));
    }

    @Test
    @DisplayName("implicit-array-decay flags an array that initialises a pointer")
    void implicitArrayDecay_flags() {
        assertEquals(1, count(new ImplicitArrayToPointerDecayChecker(), """
                void f() {
                    int a[3];
                    int* p = a;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("implicit-array-decay silent when the array is indexed")
    void implicitArrayDecay_silent() {
        assertEquals(0, count(new ImplicitArrayToPointerDecayChecker(), """
                void g(int);
                void f() {
                    int a[3];
                    g(a[0]);
                }
                """));
    }

    @Test
    @DisplayName("implicit-array-decay flags a char array that initialises a pointer")
    void implicitArrayDecay_flagsACharArrayPassedToACall() {
        assertEquals(1, count(new ImplicitArrayToPointerDecayChecker(), """
                void f() {
                    char s[8];
                    char* p = s;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("implicit-array-decay silent on a pointer passed to a call")
    void implicitArrayDecay_silentOnAPointerPassedToACall() {
        assertEquals(0, count(new ImplicitArrayToPointerDecayChecker(), """
                void g(char*);
                void f() {
                    char* s = 0;
                    g(s);
                }
                """));
    }

    @Test
    @DisplayName("implicit-array-decay flags a row of a two dimensional array")
    void implicitArrayDecay_flagsARowOfATwoDimensionalArray() {
        assertEquals(1, count(new ImplicitArrayToPointerDecayChecker(), """
                void f() {
                    int a[2][3];
                    int* p = a[0];
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("implicit-array-decay silent on an element of a two dimensional array")
    void implicitArrayDecay_silentOnAnElementOfATwoDimensionalArray() {
        assertEquals(0, count(new ImplicitArrayToPointerDecayChecker(), """
                void g(int*);
                void f() {
                    int a[2][3];
                    g(a[0][0]);
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-cond flags an int condition")
    void implicitConversionCond_flags() {
        assertEquals(1, count(new ImplicitConversionInConditionChecker(), """
                void f(int x) {
                    if (x) { }
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-cond silent for a bool condition")
    void implicitConversionCond_silent() {
        assertEquals(0, count(new ImplicitConversionInConditionChecker(), """
                void f(bool x) {
                    if (x) { }
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-cond flags an int while condition")
    void implicitConversionCond_flagsAnIntWhileCondition() {
        assertEquals(1, count(new ImplicitConversionInConditionChecker(), """
                void f(int x) {
                    while (x) { }
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-cond silent on a bool while condition")
    void implicitConversionCond_silentOnABoolWhileCondition() {
        assertEquals(0, count(new ImplicitConversionInConditionChecker(), """
                void f(bool x) {
                    while (x) { }
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-cond flags an int do-while condition")
    void implicitConversionCond_flagsAnIntDoWhileCondition() {
        assertEquals(1, count(new ImplicitConversionInConditionChecker(), """
                void f(int x) {
                    do { } while (x);
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-cond silent on a bool do-while condition")
    void implicitConversionCond_silentOnABoolDoWhileCondition() {
        assertEquals(0, count(new ImplicitConversionInConditionChecker(), """
                void f(bool x) {
                    do { } while (x);
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-return flags an int returned as a double")
    void implicitConversionReturn_flags() {
        assertEquals(1, count(new ImplicitConversionInReturnChecker(), """
                double f() {
                    return 1;
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-return silent when the type matches")
    void implicitConversionReturn_silent() {
        assertEquals(0, count(new ImplicitConversionInReturnChecker(), """
                double f() {
                    return 1.0;
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-return flags an int returned as a double")
    void implicitConversionReturn_flagsAnIntReturnedAsADouble() {
        assertEquals(1, count(new ImplicitConversionInReturnChecker(), """
                double f(int i) {
                    return i;
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-return silent on a double returned as a double")
    void implicitConversionReturn_silentOnADoubleReturnedAsADouble() {
        assertEquals(0, count(new ImplicitConversionInReturnChecker(), """
                double f(double d) {
                    return d;
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-return flags a double returned as an int")
    void implicitConversionReturn_flagsADoubleReturnedAsAnInt() {
        assertEquals(1, count(new ImplicitConversionInReturnChecker(), """
                int f(double d) {
                    return d;
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-return silent on an int returned as an int")
    void implicitConversionReturn_silentOnAnIntReturnedAsAnInt() {
        assertEquals(0, count(new ImplicitConversionInReturnChecker(), """
                int f(int i) {
                    return i;
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-arg flags an argument of the wrong type")
    void implicitConversionArg_flags() {
        assertEquals(1, count(new ImplicitConversionInArgumentChecker(), """
                void g(double);
                void f() {
                    g(1);
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-arg silent when the argument matches")
    void implicitConversionArg_silent() {
        assertEquals(0, count(new ImplicitConversionInArgumentChecker(), """
                void g(int);
                void f() {
                    g(1);
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-arg flags an int in the second argument")
    void implicitConversionArg_flagsAnIntInTheSecondArgument() {
        assertEquals(1, count(new ImplicitConversionInArgumentChecker(), """
                void g(int, double);
                void f() {
                    g(0, 1);
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-arg silent on a double in the second argument")
    void implicitConversionArg_silentOnADoubleInTheSecondArgument() {
        assertEquals(0, count(new ImplicitConversionInArgumentChecker(), """
                void g(int, double);
                void f() {
                    g(0, 1.0);
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-arg flags an int in the first argument")
    void implicitConversionArg_flagsAnIntInTheFirstArgument() {
        assertEquals(1, count(new ImplicitConversionInArgumentChecker(), """
                void g(double, int);
                void f() {
                    g(1, 0);
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-arg silent on a double in the first argument")
    void implicitConversionArg_silentOnADoubleInTheFirstArgument() {
        assertEquals(0, count(new ImplicitConversionInArgumentChecker(), """
                void g(double, int);
                void f() {
                    g(1.0, 0);
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-overload flags a converted argument")
    void implicitConversionOverload_flags() {
        assertEquals(1, count(new ImplicitConversionInOverloadChecker(), """
                void g(int);
                void g(double);
                void f() {
                    g(1.5f);
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-overload silent when an overload matches exactly")
    void implicitConversionOverload_silent() {
        assertEquals(0, count(new ImplicitConversionInOverloadChecker(), """
                void g(int);
                void g(double);
                void f() {
                    g(1);
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-overload flags a float that matches no overload")
    void implicitConversionOverload_flagsAFloatThatMatchesNoOverload() {
        assertEquals(1, count(new ImplicitConversionInOverloadChecker(), """
                void g(char);
                void g(int);
                void f() {
                    g(1.5f);
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-overload silent on a char that matches an overload")
    void implicitConversionOverload_silentOnACharThatMatchesAnOverload() {
        assertEquals(0, count(new ImplicitConversionInOverloadChecker(), """
                void g(char);
                void g(int);
                void f() {
                    g('c');
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-overload flags a bool that matches no overload")
    void implicitConversionOverload_flagsABoolThatMatchesNoOverload() {
        assertEquals(1, count(new ImplicitConversionInOverloadChecker(), """
                void g(int);
                void g(double);
                void f() {
                    g(true);
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-overload silent on a double that matches an overload")
    void implicitConversionOverload_silentOnADoubleThatMatchesAnOverload() {
        assertEquals(0, count(new ImplicitConversionInOverloadChecker(), """
                void g(int);
                void g(double);
                void f() {
                    g(2.0);
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-template flags a converted template argument")
    void implicitConversionTemplate_flags() {
        assertEquals(1, count(new ImplicitConversionInTemplateChecker(), """
                template <int N> struct A { int v; };
                void f() {
                    A<1.5> a;
                    (void)a;
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-template silent when the argument matches")
    void implicitConversionTemplate_silent() {
        assertEquals(0, count(new ImplicitConversionInTemplateChecker(), """
                template <int N> struct A { int v; };
                void f() {
                    A<1> a;
                    (void)a;
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-template flags an int argument for a float parameter")
    void implicitConversionTemplate_flagsAnIntArgumentForAFloatParameter() {
        assertEquals(1, count(new ImplicitConversionInTemplateChecker(), """
                template <float F> struct A { int v; };
                void f() {
                    A<1> a;
                    (void)a;
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-template silent on a float argument for a float parameter")
    void implicitConversionTemplate_silentOnAFloatArgumentForAFloatParameter() {
        assertEquals(0, count(new ImplicitConversionInTemplateChecker(), """
                template <float F> struct A { int v; };
                void f() {
                    A<1.5f> a;
                    (void)a;
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-template flags a double in the second template argument")
    void implicitConversionTemplate_flagsADoubleInTheSecondTemplateArgument() {
        assertEquals(1, count(new ImplicitConversionInTemplateChecker(), """
                template <int N, int M> struct A { int v; };
                void f() {
                    A<1, 2.5> a;
                    (void)a;
                }
                """));
    }

    @Test
    @DisplayName("implicit-conversion-template silent on an int in the second template argument")
    void implicitConversionTemplate_silentOnAnIntInTheSecondTemplateArgument() {
        assertEquals(0, count(new ImplicitConversionInTemplateChecker(), """
                template <int N, int M> struct A { int v; };
                void f() {
                    A<1, 2> a;
                    (void)a;
                }
                """));
    }

    // ─────────────────────────── casts ───────────────────────────

    @Test
    @DisplayName("static-cast-polymorphic flags a static_cast to a polymorphic class")
    void staticCastPolymorphic_flags() {
        assertEquals(1, count(new StaticCastOnPolymorphicChecker(), """
                struct Base { virtual void f(); };
                struct Derived : Base { void f() override; };
                void g(Base* b) {
                    Derived* d = static_cast<Derived*>(b);
                    (void)d;
                }
                """));
    }

    @Test
    @DisplayName("static-cast-polymorphic silent for a class without virtual functions")
    void staticCastPolymorphic_silent() {
        assertEquals(0, count(new StaticCastOnPolymorphicChecker(), """
                struct Plain { int x; };
                void g(Plain* p) {
                    Plain* q = static_cast<Plain*>(p);
                    (void)q;
                }
                """));
    }

    @Test
    @DisplayName("reinterpret-cast flags a cast that is not byte level")
    void reinterpretCast_flags() {
        assertEquals(1, count(new ReinterpretCastChecker(), """
                void f(void* p) {
                    int* q = reinterpret_cast<int*>(p);
                    (void)q;
                }
                """));
    }

    @Test
    @DisplayName("reinterpret-cast silent for a byte level reinterpretation")
    void reinterpretCast_silent() {
        assertEquals(0, count(new ReinterpretCastChecker(), """
                void f(void* p) {
                    char* q = reinterpret_cast<char*>(p);
                    (void)q;
                }
                """));
    }

    @Test
    @DisplayName("const-cast flags a const_cast")
    void constCast_flags() {
        assertEquals(1, count(new ConstCastChecker(), """
                void f(const char* s) {
                    char* p = const_cast<char*>(s);
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("const-cast silent when no cast is present")
    void constCast_silent() {
        assertEquals(0, count(new ConstCastChecker(), """
                void f(char* s) {
                    (void)s;
                }
                """));
    }

    @Test
    @DisplayName("c-style-cast flags a C-style cast")
    void cStyleCast_flags() {
        // No (void) cast here: it would be a second C-style cast.
        assertEquals(1, count(new CStyleCastChecker(), """
                void f(double d) {
                    int i = (int)d;
                }
                """));
    }

    @Test
    @DisplayName("c-style-cast silent when no cast is present")
    void cStyleCast_silent() {
        assertEquals(0, count(new CStyleCastChecker(), """
                void f(int i) {
                    int j = i;
                }
                """));
    }

    @Test
    @DisplayName("reinterpret-cast-pointer flags a cast between pointer types")
    void reinterpretCastPointer_flags() {
        assertEquals(1, count(new ReinterpretCastOnPointerChecker(), """
                void f(void* p) {
                    int* q = reinterpret_cast<int*>(p);
                    (void)q;
                }
                """));
    }

    @Test
    @DisplayName("reinterpret-cast-pointer silent when the target is not a pointer")
    void reinterpretCastPointer_silent() {
        assertEquals(0, count(new ReinterpretCastOnPointerChecker(), """
                void f(int* p) {
                    int i = (int)p;
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("reinterpret-cast-to-pointer flags a cast that produces a pointer")
    void reinterpretCastToPointer_flags() {
        assertEquals(1, count(new ReinterpretCastToPointerChecker(), """
                void f(void* p) {
                    int* q = reinterpret_cast<int*>(p);
                    (void)q;
                }
                """));
    }

    @Test
    @DisplayName("reinterpret-cast-to-pointer silent when the target is an integer")
    void reinterpretCastToPointer_silent() {
        assertEquals(0, count(new ReinterpretCastToPointerChecker(), """
                void f(int* p) {
                    int i = reinterpret_cast<int>(p);
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("const-cast-removal flags a const_cast that drops the qualifier")
    void constCastRemoval_flags() {
        assertEquals(1, count(new ConstCastRemovalChecker(), """
                void f() {
                    const char* s = "x";
                    char* p = const_cast<char*>(s);
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("const-cast-removal silent when the const_cast only adds a qualifier")
    void constCastRemoval_silent() {
        assertEquals(0, count(new ConstCastRemovalChecker(), """
                void f(char* s) {
                    char* p = const_cast<char*>(s);
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("cast-removes-const flags a cast that drops the qualifier")
    void castRemovesConst_flags() {
        assertEquals(1, count(new CastRemovesConstChecker(), """
                void f() {
                    const char* s = "x";
                    char* p = (char*)s;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("cast-removes-const silent when nothing is qualified")
    void castRemovesConst_silent() {
        assertEquals(0, count(new CastRemovesConstChecker(), """
                void f(char* s) {
                    char* p = (char*)s;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("cast-to-inappropriate-type flags a cast between number kinds")
    void castToInappropriateType_flags() {
        assertEquals(1, count(new CastToInappropriateTypeChecker(), """
                void f(double d) {
                    int i = (int)d;
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("cast-to-inappropriate-type silent for a cast inside one kind")
    void castToInappropriateType_silent() {
        assertEquals(0, count(new CastToInappropriateTypeChecker(), """
                void f(int i) {
                    int j = (int)i;
                    (void)j;
                }
                """));
    }

    @Test
    @DisplayName("function-pointer-cast flags a cast of a function pointer to another type")
    void functionPointerCast_flags() {
        assertEquals(1, count(new FunctionPointerCastChecker(), """
                void f() {
                    void (*a)(int) = 0;
                    int i = (int)a;
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("function-pointer-cast silent when neither side is a function pointer")
    void functionPointerCast_silent() {
        assertEquals(0, count(new FunctionPointerCastChecker(), """
                void f() {
                    int a = 0;
                    double d = (double)a;
                    (void)d;
                }
                """));
    }

    @Test
    @DisplayName("array-to-pointer-cast flags a cast between an array and a pointer")
    void arrayToPointerCast_flags() {
        assertEquals(1, count(new ArrayToPointerCastChecker(), """
                void f() {
                    int a[3];
                    int* p = (int*)a;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("array-to-pointer-cast silent when no array is involved")
    void arrayToPointerCast_silent() {
        assertEquals(0, count(new ArrayToPointerCastChecker(), """
                void f() {
                    int* p = 0;
                    int i = (int)p;
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("pointer-to-integer-cast flags a pointer cast to an integer")
    void pointerToIntegerCast_flags() {
        assertEquals(1, count(new PointerToIntegerCastChecker(), """
                void f(int* p) {
                    int i = (int)p;
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("pointer-to-integer-cast silent when no pointer is cast")
    void pointerToIntegerCast_silent() {
        assertEquals(0, count(new PointerToIntegerCastChecker(), """
                void f(int* p) {
                    int* q = (int*)p;
                    (void)q;
                }
                """));
    }

    @Test
    @DisplayName("integer-to-pointer-cast flags an integer cast to a pointer")
    void integerToPointerCast_flags() {
        assertEquals(1, count(new IntegerToPointerCastChecker(), """
                void f(int i) {
                    int* p = (int*)i;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("integer-to-pointer-cast silent when no integer is cast")
    void integerToPointerCast_silent() {
        assertEquals(0, count(new IntegerToPointerCastChecker(), """
                void f(int* p) {
                    int* q = (int*)p;
                    (void)q;
                }
                """));
    }

    @Test
    @DisplayName("function-style-cast-on-class flags the functional notation")
    void functionStyleCastOnClass_flags() {
        assertEquals(1, count(new FunctionStyleCastOnClassChecker(), """
                struct Point {
                    int x;
                    Point(int v) : x(v) { }
                };
                void f() {
                    Point p = Point(1);
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("function-style-cast-on-class silent without a functional cast")
    void functionStyleCastOnClass_silent() {
        assertEquals(0, count(new FunctionStyleCastOnClassChecker(), """
                struct Point {
                    int x;
                    Point(int v) : x(v) { }
                };
                void f() {
                    Point p(1);
                    (void)p;
                }
                """));
    }

    // ─────────────────────────── assignments ───────────────────────────

    @Test
    @DisplayName("narrowing-initializer flags a narrowing value in a braced list")
    void narrowingInitializer_flags() {
        assertEquals(1, count(new NarrowingInInitializerChecker(), """
                void f() {
                    int a[2] = {1.5, 2};
                    (void)a;
                }
                """));
    }

    @Test
    @DisplayName("narrowing-initializer silent when every value fits")
    void narrowingInitializer_silent() {
        assertEquals(0, count(new NarrowingInInitializerChecker(), """
                void f() {
                    int a[2] = {1, 2};
                    (void)a;
                }
                """));
    }

    @Test
    @DisplayName("narrowing-initializer flags a double in a long array")
    void narrowingInitializer_flagsADoubleInALongArray() {
        assertEquals(1, count(new NarrowingInInitializerChecker(), """
                void f() {
                    long a[2] = {1.5, 2};
                    (void)a;
                }
                """));
    }

    @Test
    @DisplayName("narrowing-initializer silent on integers in a long array")
    void narrowingInitializer_silentOnIntegersInALongArray() {
        assertEquals(0, count(new NarrowingInInitializerChecker(), """
                void f() {
                    long a[2] = {1, 2};
                    (void)a;
                }
                """));
    }

    @Test
    @DisplayName("narrowing-initializer flags a literal that does not fit a char array")
    void narrowingInitializer_flagsALiteralThatDoesNotFitACharArray() {
        assertEquals(1, count(new NarrowingInInitializerChecker(), """
                void f() {
                    char a[2] = {300, 2};
                    (void)a;
                }
                """));
    }

    @Test
    @DisplayName("narrowing-initializer silent on a literal that fits a char array")
    void narrowingInitializer_silentOnALiteralThatFitsACharArray() {
        assertEquals(0, count(new NarrowingInInitializerChecker(), """
                void f() {
                    char a[2] = {100, 2};
                    (void)a;
                }
                """));
    }

    @Test
    @DisplayName("narrowing-assignment flags a value assigned to a narrower object")
    void narrowingAssignment_flags() {
        assertEquals(1, count(new NarrowingAssignmentChecker(), """
                void f() {
                    int i = 3.5;
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("narrowing-assignment silent when nothing is narrowed")
    void narrowingAssignment_silent() {
        assertEquals(0, count(new NarrowingAssignmentChecker(), """
                void f() {
                    int i = 3;
                    double d = 2.5;
                    (void)i;
                    (void)d;
                }
                """));
    }

    @Test
    @DisplayName("narrowing-assignment flags a double assigned to an int")
    void narrowingAssignment_flagsADoubleAssignedToAnInt() {
        assertEquals(1, count(new NarrowingAssignmentChecker(), """
                void f() {
                    int i = 0;
                    i = 3.5;
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("narrowing-assignment silent on an int assigned to an int")
    void narrowingAssignment_silentOnAnIntAssignedToAnInt() {
        assertEquals(0, count(new NarrowingAssignmentChecker(), """
                void f() {
                    int i = 0;
                    i = 3;
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("narrowing-assignment flags a double assigned to a short")
    void narrowingAssignment_flagsADoubleAssignedToAShort() {
        assertEquals(1, count(new NarrowingAssignmentChecker(), """
                void f(short s) {
                    s = 3.5;
                    (void)s;
                }
                """));
    }

    @Test
    @DisplayName("narrowing-assignment silent on an int assigned to a double")
    void narrowingAssignment_silentOnAnIntAssignedToADouble() {
        assertEquals(0, count(new NarrowingAssignmentChecker(), """
                void f(double d) {
                    d = 3;
                    (void)d;
                }
                """));
    }

    @Test
    @DisplayName("wider-essential-type-assignment flags a composite expression")
    void widerEssentialTypeAssignment_flags() {
        assertEquals(1, count(new WiderEssentialTypeAssignmentChecker(), """
                void f() {
                    int i = 1 + 2.5;
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("wider-essential-type-assignment silent when the types match")
    void widerEssentialTypeAssignment_silent() {
        assertEquals(0, count(new WiderEssentialTypeAssignmentChecker(), """
                void f() {
                    double d = 1 + 2.5;
                    (void)d;
                }
                """));
    }

    @Test
    @DisplayName("wider-essential-type-assignment flags a floating composite")
    void widerEssentialTypeAssignment_flagsAFloatingComposite() {
        assertEquals(1, count(new WiderEssentialTypeAssignmentChecker(), """
                void f() {
                    int i = 1.5 + 2.5;
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("wider-essential-type-assignment silent on a floating composite in a double")
    void widerEssentialTypeAssignment_silentOnAFloatingCompositeInADouble() {
        assertEquals(0, count(new WiderEssentialTypeAssignmentChecker(), """
                void f() {
                    double d = 1.5 + 2.5;
                    (void)d;
                }
                """));
    }

    @Test
    @DisplayName("wider-essential-type-assignment flags a composite that ends in a floating value")
    void widerEssentialTypeAssignment_flagsACompositeThatEndsInAFloatingValue() {
        assertEquals(1, count(new WiderEssentialTypeAssignmentChecker(), """
                void f() {
                    int i = 1 + 2 + 3.5;
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("wider-essential-type-assignment silent on the same composite in a double")
    void widerEssentialTypeAssignment_silentOnTheSameCompositeInADouble() {
        assertEquals(0, count(new WiderEssentialTypeAssignmentChecker(), """
                void f() {
                    double d = 1 + 2 + 3.5;
                    (void)d;
                }
                """));
    }

    @Test
    @DisplayName("array-decay-in-arg flags an array passed to a pointer parameter")
    void arrayDecayInArg_flags() {
        assertEquals(1, count(new ArrayDecayInArgChecker(), """
                void g(int*);
                void f() {
                    int a[3];
                    g(a);
                }
                """));
    }

    @Test
    @DisplayName("array-decay-in-arg silent when the parameter is not a pointer")
    void arrayDecayInArg_silent() {
        assertEquals(0, count(new ArrayDecayInArgChecker(), """
                void g(int);
                void f() {
                    int a[3];
                    g(a[0]);
                }
                """));
    }

    @Test
    @DisplayName("integer-null-pointer-constant flags the literal zero")
    void integerNullPointerConstant_flags() {
        assertEquals(1, count(new IntegerNullPointerConstantChecker(), """
                void f() {
                    int* p = 0;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("integer-null-pointer-constant silent for nullptr")
    void integerNullPointerConstant_silent() {
        assertEquals(0, count(new IntegerNullPointerConstantChecker(), """
                void f() {
                    int* p = nullptr;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("integer-null-pointer-constant flags a zero passed to a pointer parameter")
    void integerNullPointerConstant_flagsAZeroPassedToAPointerParameter() {
        assertEquals(1, count(new IntegerNullPointerConstantChecker(), """
                void g(int*);
                void f() {
                    g(0);
                }
                """));
    }

    @Test
    @DisplayName("integer-null-pointer-constant silent on a nullptr passed to a pointer parameter")
    void integerNullPointerConstant_silentOnANullptrPassedToAPointerParameter() {
        assertEquals(0, count(new IntegerNullPointerConstantChecker(), """
                void g(int*);
                void f() {
                    g(nullptr);
                }
                """));
    }

    @Test
    @DisplayName("integer-null-pointer-constant flags a zero in a char pointer initialiser")
    void integerNullPointerConstant_flagsAZeroInACharPointerInitialiser() {
        assertEquals(1, count(new IntegerNullPointerConstantChecker(), """
                void f() {
                    char* p = 0;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("integer-null-pointer-constant silent on a nullptr in a char pointer initialiser")
    void integerNullPointerConstant_silentOnANullptrInACharPointerInitialiser() {
        assertEquals(0, count(new IntegerNullPointerConstantChecker(), """
                void f() {
                    char* p = nullptr;
                    (void)p;
                }
                """));
    }

    // ─────────────────────────── operators ───────────────────────────

    @Test
    @DisplayName("pmf-comparison-non-nullptr flags a member pointer compared with zero")
    void pmfComparisonNonNullptr_flags() {
        assertEquals(1, count(new PmfComparisonNonNullptrChecker(), """
                struct D { void f(); };
                void g() {
                    void D::*mp = &D::f;
                    if (mp != 0) { }
                }
                """));
    }

    @Test
    @DisplayName("pmf-comparison-non-nullptr silent for a comparison with nullptr")
    void pmfComparisonNonNullptr_silent() {
        assertEquals(0, count(new PmfComparisonNonNullptrChecker(), """
                struct D { void f(); };
                void g() {
                    void D::*mp = &D::f;
                    if (mp != nullptr) { }
                }
                """));
    }

    @Test
    @DisplayName("pmf-comparison-non-nullptr flags an equality with zero")
    void pmfComparisonNonNullptr_flagsAnEqualityWithZero() {
        assertEquals(1, count(new PmfComparisonNonNullptrChecker(), """
                struct D { void f(); };
                void g() {
                    void D::*mp = &D::f;
                    if (mp == 0) { }
                }
                """));
    }

    @Test
    @DisplayName("pmf-comparison-non-nullptr silent on an equality with nullptr")
    void pmfComparisonNonNullptr_silentOnAnEqualityWithNullptr() {
        assertEquals(0, count(new PmfComparisonNonNullptrChecker(), """
                struct D { void f(); };
                void g() {
                    void D::*mp = &D::f;
                    if (mp == nullptr) { }
                }
                """));
    }

    @Test
    @DisplayName("pmf-comparison-non-nullptr flags an inequality with zero")
    void pmfComparisonNonNullptr_flagsAnInequalityWithZero() {
        assertEquals(1, count(new PmfComparisonNonNullptrChecker(), """
                struct D { void f(); };
                void g() {
                    void D::*mp = &D::f;
                    if (0 != mp) { }
                }
                """));
    }

    @Test
    @DisplayName("pmf-comparison-non-nullptr silent on an inequality with nullptr")
    void pmfComparisonNonNullptr_silentOnAnInequalityWithNullptr() {
        assertEquals(0, count(new PmfComparisonNonNullptrChecker(), """
                struct D { void f(); };
                void g() {
                    void D::*mp = &D::f;
                    if (nullptr != mp) { }
                }
                """));
    }

    @Test
    @DisplayName("shift-negative-operand flags a shift by a negative amount")
    void shiftNegativeOperand_flags() {
        assertEquals(1, count(new ShiftNegativeOperandChecker(), """
                void f(int x) {
                    x = x << -1;
                }
                """));
    }

    @Test
    @DisplayName("shift-negative-operand silent for a positive shift")
    void shiftNegativeOperand_silent() {
        assertEquals(0, count(new ShiftNegativeOperandChecker(), """
                void f(int x) {
                    x = x << 1;
                }
                """));
    }

    @Test
    @DisplayName("shift-negative-operand flags a right shift by a negative amount")
    void shiftNegativeOperand_flagsARightShiftByANegativeAmount() {
        assertEquals(1, count(new ShiftNegativeOperandChecker(), """
                void f(int x) {
                    x = x >> -1;
                }
                """));
    }

    @Test
    @DisplayName("shift-negative-operand silent on a right shift by a positive amount")
    void shiftNegativeOperand_silentOnARightShiftByAPositiveAmount() {
        assertEquals(0, count(new ShiftNegativeOperandChecker(), """
                void f(int x) {
                    x = x >> 1;
                }
                """));
    }

    @Test
    @DisplayName("shift-negative-operand flags a left shift by a negative amount")
    void shiftNegativeOperand_flagsALeftShiftByANegativeAmount() {
        assertEquals(1, count(new ShiftNegativeOperandChecker(), """
                void f(int x) {
                    x = x << -2;
                }
                """));
    }

    @Test
    @DisplayName("shift-negative-operand silent on a left shift by a positive amount")
    void shiftNegativeOperand_silentOnALeftShiftByAPositiveAmount() {
        assertEquals(0, count(new ShiftNegativeOperandChecker(), """
                void f(int x) {
                    x = x << 2;
                }
                """));
    }

    @Test
    @DisplayName("shift-out-of-range flags a shift of the whole operand width")
    void shiftOutOfRange_flags() {
        assertEquals(1, count(new ShiftOutOfRangeChecker(), """
                void f(int x) {
                    x = x << 32;
                }
                """));
    }

    @Test
    @DisplayName("shift-out-of-range silent for a shift inside the width")
    void shiftOutOfRange_silent() {
        assertEquals(0, count(new ShiftOutOfRangeChecker(), """
                void f(int x) {
                    x = x << 31;
                }
                """));
    }

    @Test
    @DisplayName("shift-out-of-range flags a right shift of the operand width")
    void shiftOutOfRange_flagsARightShiftOfTheOperandWidth() {
        assertEquals(1, count(new ShiftOutOfRangeChecker(), """
                void f(int x) {
                    x = x >> 32;
                }
                """));
    }

    @Test
    @DisplayName("shift-out-of-range silent on a right shift inside the width")
    void shiftOutOfRange_silentOnARightShiftInsideTheWidth() {
        assertEquals(0, count(new ShiftOutOfRangeChecker(), """
                void f(int x) {
                    x = x >> 31;
                }
                """));
    }

    @Test
    @DisplayName("shift-out-of-range flags a left shift beyond the operand width")
    void shiftOutOfRange_flagsALeftShiftBeyondTheOperandWidth() {
        assertEquals(1, count(new ShiftOutOfRangeChecker(), """
                void f(int x) {
                    x = x << 64;
                }
                """));
    }

    @Test
    @DisplayName("shift-out-of-range silent on a left shift inside the width")
    void shiftOutOfRange_silentOnALeftShiftInsideTheWidth() {
        assertEquals(0, count(new ShiftOutOfRangeChecker(), """
                void f(int x) {
                    x = x << 16;
                }
                """));
    }

    @Test
    @DisplayName("mixed-essential-types flags an int added to a double")
    void mixedEssentialTypes_flags() {
        assertEquals(1, count(new MixedEssentialTypesChecker(), """
                void f(int i, double d) {
                    double r = i + d;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("mixed-essential-types silent for two integers")
    void mixedEssentialTypes_silent() {
        assertEquals(0, count(new MixedEssentialTypesChecker(), """
                void f(int i, int j) {
                    int r = i + j;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("mixed-essential-types flags a long multiplied with a double")
    void mixedEssentialTypes_flagsALongMultipliedWithADouble() {
        assertEquals(1, count(new MixedEssentialTypesChecker(), """
                void f(long l, double d) {
                    double r = l * d;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("mixed-essential-types silent on two longs")
    void mixedEssentialTypes_silentOnTwoLongs() {
        assertEquals(0, count(new MixedEssentialTypesChecker(), """
                void f(long l, long m) {
                    long r = l * m;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("mixed-essential-types flags a character added to a double")
    void mixedEssentialTypes_flagsACharacterAddedToADouble() {
        assertEquals(1, count(new MixedEssentialTypesChecker(), """
                void f(char c, double d) {
                    double r = c + d;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("mixed-essential-types silent on two characters")
    void mixedEssentialTypes_silentOnTwoCharacters() {
        assertEquals(0, count(new MixedEssentialTypesChecker(), """
                void f(char c, char e) {
                    int r = c + e;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("inappropriate-operand-type flags a floating point remainder")
    void inappropriateOperandType_flags() {
        assertEquals(1, count(new InappropriateOperandTypeChecker(), """
                void f(double d) {
                    int r = 5 % d;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("inappropriate-operand-type silent for two integers")
    void inappropriateOperandType_silent() {
        assertEquals(0, count(new InappropriateOperandTypeChecker(), """
                void f(int a, int b) {
                    int r = a % b;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("inappropriate-operand-type flags a bitwise and with a floating operand")
    void inappropriateOperandType_flagsABitwiseAndWithAFloatingOperand() {
        assertEquals(1, count(new InappropriateOperandTypeChecker(), """
                void f(double d) {
                    int r = 5 & d;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("inappropriate-operand-type silent on a bitwise and with two unsigned integers")
    void inappropriateOperandType_silentOnABitwiseAndWithTwoUnsignedIntegers() {
        assertEquals(0, count(new InappropriateOperandTypeChecker(), """
                void f(unsigned int a, unsigned int b) {
                    int r = a & b;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("inappropriate-operand-type flags a bitwise or with a floating operand")
    void inappropriateOperandType_flagsABitwiseOrWithAFloatingOperand() {
        assertEquals(1, count(new InappropriateOperandTypeChecker(), """
                void f(double d) {
                    int r = 5 | d;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("inappropriate-operand-type silent on a bitwise or with two unsigned integers")
    void inappropriateOperandType_silentOnABitwiseOrWithTwoUnsignedIntegers() {
        assertEquals(0, count(new InappropriateOperandTypeChecker(), """
                void f(unsigned int a, unsigned int b) {
                    int r = a | b;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("inappropriate-operand-type flags a bitwise and with a pointer operand")
    void inappropriateOperandType_flagsABitwiseAndWithAPointerOperand() {
        assertEquals(1, count(new InappropriateOperandTypeChecker(), """
                void f(int a, int* p) {
                    int r = a & p;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("inappropriate-operand-type flags a shift with a floating operand")
    void inappropriateOperandType_flagsAShiftWithAFloatingOperand() {
        assertEquals(1, count(new InappropriateOperandTypeChecker(), """
                void f(int a, double d) {
                    int r = a << d;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("char-type-arithmetic flags arithmetic on a character")
    void charTypeArithmetic_flags() {
        assertEquals(1, count(new CharTypeArithmeticChecker(), """
                void f(char c) {
                    int r = c + 1;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("char-type-arithmetic silent for two integers")
    void charTypeArithmetic_silent() {
        assertEquals(0, count(new CharTypeArithmeticChecker(), """
                void f(int a, int b) {
                    int r = a + b;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("char-type-arithmetic flags a subtraction on a character")
    void charTypeArithmetic_flagsASubtractionOnACharacter() {
        assertEquals(1, count(new CharTypeArithmeticChecker(), """
                void f(char c) {
                    int r = c - 1;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("char-type-arithmetic silent on a subtraction on two integers")
    void charTypeArithmetic_silentOnASubtractionOnTwoIntegers() {
        assertEquals(0, count(new CharTypeArithmeticChecker(), """
                void f(int a, int b) {
                    int r = a - b;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("char-type-arithmetic flags a multiplication on a character")
    void charTypeArithmetic_flagsAMultiplicationOnACharacter() {
        assertEquals(1, count(new CharTypeArithmeticChecker(), """
                void f(char c) {
                    int r = c * 2;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("char-type-arithmetic silent on a multiplication on two integers")
    void charTypeArithmetic_silentOnAMultiplicationOnTwoIntegers() {
        assertEquals(0, count(new CharTypeArithmeticChecker(), """
                void f(int a, int b) {
                    int r = a * b;
                    (void)r;
                }
                """));
    }

    // ─────────────────────────── side effects ───────────────────────────

    @Test
    @DisplayName("sizeof-side-effect flags a sizeof over a call")
    void sizeofSideEffect_flags() {
        assertEquals(1, count(new SizeofSideEffectChecker(), """
                void g();
                void f() {
                    int n = sizeof(g());
                    (void)n;
                }
                """));
    }

    @Test
    @DisplayName("sizeof-side-effect silent for a sizeof over a variable")
    void sizeofSideEffect_silent() {
        assertEquals(0, count(new SizeofSideEffectChecker(), """
                void f(int x) {
                    int n = sizeof(x);
                    (void)n;
                }
                """));
    }

    @Test
    @DisplayName("sizeof-side-effect flags a sizeof over a call with an argument")
    void sizeofSideEffect_flagsASizeofOverACallWithAnArgument() {
        assertEquals(1, count(new SizeofSideEffectChecker(), """
                void g(int);
                void f() {
                    int n = sizeof(g(1));
                    (void)n;
                }
                """));
    }

    @Test
    @DisplayName("sizeof-side-effect silent on a sizeof over an arithmetic expression")
    void sizeofSideEffect_silentOnASizeofOverAnArithmeticExpression() {
        assertEquals(0, count(new SizeofSideEffectChecker(), """
                void f(int x) {
                    int n = sizeof(x + 1);
                    (void)n;
                }
                """));
    }

    @Test
    @DisplayName("sizeof-side-effect flags a sizeof over an increment")
    void sizeofSideEffect_flagsASizeofOverAnIncrement() {
        assertEquals(1, count(new SizeofSideEffectChecker(), """
                void f(int x) {
                    int n = sizeof(x++);
                    (void)n;
                }
                """));
    }

    @Test
    @DisplayName("sizeof-side-effect silent on a sizeof over a multiplication")
    void sizeofSideEffect_silentOnASizeofOverAMultiplication() {
        assertEquals(0, count(new SizeofSideEffectChecker(), """
                void f(int x) {
                    int n = sizeof(x * 2);
                    (void)n;
                }
                """));
    }

    @Test
    @DisplayName("assignment-result-used flags a nested assignment")
    void assignmentResultUsed_flags() {
        assertEquals(1, count(new AssignmentResultUsedChecker(), """
                void f() {
                    int a = 0;
                    int b = 0;
                    a = b = 3;
                    (void)a;
                }
                """));
    }

    @Test
    @DisplayName("assignment-result-used silent for a plain assignment")
    void assignmentResultUsed_silent() {
        assertEquals(0, count(new AssignmentResultUsedChecker(), """
                void f() {
                    int a = 0;
                    a = 3;
                    (void)a;
                }
                """));
    }

    @Test
    @DisplayName("assignment-result-used flags an assignment passed as an argument")
    void assignmentResultUsed_flagsAnAssignmentPassedAsAnArgument() {
        assertEquals(1, count(new AssignmentResultUsedChecker(), """
                void g(int);
                void f() {
                    int a = 0;
                    g(a = 3);
                }
                """));
    }

    @Test
    @DisplayName("assignment-result-used silent on a plain argument")
    void assignmentResultUsed_silentOnAPlainArgument() {
        assertEquals(0, count(new AssignmentResultUsedChecker(), """
                void g(int);
                void f() {
                    int a = 0;
                    g(a);
                }
                """));
    }

    @Test
    @DisplayName("assignment-result-used flags an assignment bound to a variable")
    void assignmentResultUsed_flagsAnAssignmentBoundToAVariable() {
        assertEquals(1, count(new AssignmentResultUsedChecker(), """
                void f() {
                    int a = 0;
                    int b = (a = 3);
                    (void)b;
                }
                """));
    }

    @Test
    @DisplayName("assignment-result-used silent on a plain initialiser")
    void assignmentResultUsed_silentOnAPlainInitialiser() {
        assertEquals(0, count(new AssignmentResultUsedChecker(), """
                void f() {
                    int a = 0;
                    int b = a;
                    (void)b;
                }
                """));
    }

    @Test
    @DisplayName("logical-and-side-effect flags a side effect in the right operand")
    void logicalAndSideEffect_flags() {
        assertEquals(1, count(new LogicalAndSideEffectChecker(), """
                void f(int a) {
                    bool r = a && (a = 3);
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("logical-and-side-effect silent without a side effect")
    void logicalAndSideEffect_silent() {
        assertEquals(0, count(new LogicalAndSideEffectChecker(), """
                void f(int a) {
                    bool r = a && a;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("logical-and-side-effect flags a disjunction with a side effect")
    void logicalAndSideEffect_flagsADisjunctionWithASideEffect() {
        assertEquals(1, count(new LogicalAndSideEffectChecker(), """
                void f(int a) {
                    bool r = a || (a = 3);
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("logical-and-side-effect silent on a disjunction without a side effect")
    void logicalAndSideEffect_silentOnADisjunctionWithoutASideEffect() {
        assertEquals(0, count(new LogicalAndSideEffectChecker(), """
                void f(int a) {
                    bool r = a || a;
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("logical-and-side-effect flags a conjunction with a compound assignment")
    void logicalAndSideEffect_flagsAConjunctionWithACompoundAssignment() {
        assertEquals(1, count(new LogicalAndSideEffectChecker(), """
                void f(int a) {
                    bool r = a && (a += 3);
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("logical-and-side-effect silent on a conjunction with a plain sum")
    void logicalAndSideEffect_silentOnAConjunctionWithAPlainSum() {
        assertEquals(0, count(new LogicalAndSideEffectChecker(), """
                void f(int a) {
                    bool r = a && (a + 3);
                    (void)r;
                }
                """));
    }

    @Test
    @DisplayName("initializer-side-effect flags a call inside an initializer list")
    void initializerSideEffect_flags() {
        assertEquals(1, count(new InitializerSideEffectChecker(), """
                void g();
                void f() {
                    int a[2] = {g(), 1};
                    (void)a;
                }
                """));
    }

    @Test
    @DisplayName("initializer-side-effect silent for plain values")
    void initializerSideEffect_silent() {
        assertEquals(0, count(new InitializerSideEffectChecker(), """
                void f() {
                    int a[2] = {1, 2};
                    (void)a;
                }
                """));
    }

    @Test
    @DisplayName("initializer-side-effect flags a call in a struct initialiser")
    void initializerSideEffect_flagsACallInAStructInitialiser() {
        assertEquals(1, count(new InitializerSideEffectChecker(), """
                struct S { int x; int y; };
                void g();
                void f() {
                    S s = {1, g()};
                    (void)s;
                }
                """));
    }

    @Test
    @DisplayName("initializer-side-effect silent on plain values in a struct initialiser")
    void initializerSideEffect_silentOnPlainValuesInAStructInitialiser() {
        assertEquals(0, count(new InitializerSideEffectChecker(), """
                struct S { int x; int y; };
                void f() {
                    S s = {1, 2};
                    (void)s;
                }
                """));
    }

    @Test
    @DisplayName("initializer-side-effect flags a call in the second element of an array initialiser")
    void initializerSideEffect_flagsACallInTheSecondElementOfAnArrayInitialiser() {
        assertEquals(1, count(new InitializerSideEffectChecker(), """
                void g();
                void f() {
                    int a[2] = {1, g()};
                    (void)a;
                }
                """));
    }

    @Test
    @DisplayName("initializer-side-effect silent on plain values in an array initialiser")
    void initializerSideEffect_silentOnPlainValuesInAnArrayInitialiser() {
        assertEquals(0, count(new InitializerSideEffectChecker(), """
                void f() {
                    int a[2] = {1, 2};
                    (void)a;
                }
                """));
    }

    @Test
    @DisplayName("evaluation-order-side-effect flags two side effect operands")
    void evaluationOrderSideEffect_flags() {
        assertEquals(1, count(new EvaluationOrderSideEffectChecker(), """
                void g();
                void h();
                void f() {
                    int x = g() + h();
                    (void)x;
                }
                """));
    }

    @Test
    @DisplayName("evaluation-order-side-effect silent with a single side effect")
    void evaluationOrderSideEffect_silent() {
        assertEquals(0, count(new EvaluationOrderSideEffectChecker(), """
                void g();
                void f() {
                    int x = g() + 1;
                    (void)x;
                }
                """));
    }

    @Test
    @DisplayName("evaluation-order-side-effect flags a multiplication of two calls")
    void evaluationOrderSideEffect_flagsAMultiplicationOfTwoCalls() {
        assertEquals(1, count(new EvaluationOrderSideEffectChecker(), """
                void g();
                void h();
                void f() {
                    int x = g() * h();
                    (void)x;
                }
                """));
    }

    @Test
    @DisplayName("evaluation-order-side-effect silent on a multiplication with one call")
    void evaluationOrderSideEffect_silentOnAMultiplicationWithOneCall() {
        assertEquals(0, count(new EvaluationOrderSideEffectChecker(), """
                void g();
                void f() {
                    int x = g() * 1;
                    (void)x;
                }
                """));
    }

    @Test
    @DisplayName("evaluation-order-side-effect flags a subtraction of two calls")
    void evaluationOrderSideEffect_flagsASubtractionOfTwoCalls() {
        assertEquals(1, count(new EvaluationOrderSideEffectChecker(), """
                void g();
                void h();
                void f() {
                    int x = g() - h();
                    (void)x;
                }
                """));
    }

    @Test
    @DisplayName("evaluation-order-side-effect silent on a subtraction with one call")
    void evaluationOrderSideEffect_silentOnASubtractionWithOneCall() {
        assertEquals(0, count(new EvaluationOrderSideEffectChecker(), """
                void g();
                void f() {
                    int x = g() - 1;
                    (void)x;
                }
                """));
    }

    // ─────────────────────────── library behaviour ───────────────────────────

    @Test
    @DisplayName("implementation-defined flags a call with implementation-defined behaviour")
    void implementationDefined_flags() {
        assertEquals(1, count(new ImplementationDefinedBehaviourChecker(), """
                extern void* setlocale(int, const char*);
                void f() {
                    setlocale(0, 0);
                }
                """));
    }

    @Test
    @DisplayName("implementation-defined silent for an ordinary function")
    void implementationDefined_silent() {
        assertEquals(0, count(new ImplementationDefinedBehaviourChecker(), """
                extern int puts(const char*);
                void f() {
                    puts("x");
                }
                """));
    }

    @Test
    @DisplayName("implementation-defined flags a getenv call")
    void implementationDefined_flagsAGetenvCall() {
        assertEquals(1, count(new ImplementationDefinedBehaviourChecker(), """
                extern char* getenv(const char*);
                void f() {
                    getenv("PATH");
                }
                """));
    }

    @Test
    @DisplayName("implementation-defined silent on a strlen call")
    void implementationDefined_silentOnAStrlenCall() {
        assertEquals(0, count(new ImplementationDefinedBehaviourChecker(), """
                extern unsigned long strlen(const char*);
                void f() {
                    strlen("x");
                }
                """));
    }

    @Test
    @DisplayName("implementation-defined flags a localtime call")
    void implementationDefined_flagsALocaltimeCall() {
        assertEquals(1, count(new ImplementationDefinedBehaviourChecker(), """
                extern char* localtime(const unsigned long*);
                void f() {
                    localtime(0);
                }
                """));
    }

    @Test
    @DisplayName("implementation-defined silent on an abs call")
    void implementationDefined_silentOnAnAbsCall() {
        assertEquals(0, count(new ImplementationDefinedBehaviourChecker(), """
                extern int abs(int);
                void f() {
                    abs(-1);
                }
                """));
    }

    @Test
    @DisplayName("unspecified-behaviour flags a call with unspecified behaviour")
    void unspecifiedBehaviour_flags() {
        assertEquals(1, count(new UnspecifiedBehaviourChecker(), """
                extern int remove(const char*);
                void f() {
                    remove("x");
                }
                """));
    }

    @Test
    @DisplayName("unspecified-behaviour silent for an ordinary function")
    void unspecifiedBehaviour_silent() {
        assertEquals(0, count(new UnspecifiedBehaviourChecker(), """
                extern int puts(const char*);
                void f() {
                    puts("x");
                }
                """));
    }

    @Test
    @DisplayName("unspecified-behaviour flags a realloc call")
    void unspecifiedBehaviour_flagsAReallocCall() {
        assertEquals(1, count(new UnspecifiedBehaviourChecker(), """
                extern void* realloc(void*, unsigned long);
                void f() {
                    realloc(0, 10);
                }
                """));
    }

    @Test
    @DisplayName("unspecified-behaviour silent on a strlen call")
    void unspecifiedBehaviour_silentOnAStrlenCall() {
        assertEquals(0, count(new UnspecifiedBehaviourChecker(), """
                extern unsigned long strlen(const char*);
                void f() {
                    strlen("x");
                }
                """));
    }

    @Test
    @DisplayName("unspecified-behaviour flags an ungetc call")
    void unspecifiedBehaviour_flagsAnUngetcCall() {
        assertEquals(1, count(new UnspecifiedBehaviourChecker(), """
                extern int ungetc(int, void*);
                void f() {
                    ungetc(0, 0);
                }
                """));
    }

    @Test
    @DisplayName("unspecified-behaviour silent on an abs call")
    void unspecifiedBehaviour_silentOnAnAbsCall() {
        assertEquals(0, count(new UnspecifiedBehaviourChecker(), """
                extern int abs(int);
                void f() {
                    abs(-1);
                }
                """));
    }

    // ─────────────────────────── housekeeping ───────────────────────────

    @Test
    @DisplayName("every rule has a kebab-case id and reports through the shared helper")
    void rulesAreWellFormed() {
        AstChecker[] rules = {
            new ImplicitNarrowingConversionChecker(),
            new ImplicitIntegralConversionChecker(),
            new ImplicitFloatingConversionChecker(),
            new ImplicitBoolConversionChecker(),
            new ImplicitPointerConversionChecker(),
            new ImplicitArrayToPointerDecayChecker(),
            new StaticCastOnPolymorphicChecker(),
            new ReinterpretCastChecker(),
            new ConstCastChecker(),
            new CStyleCastChecker(),
            new ReinterpretCastOnPointerChecker(),
            new ConstCastRemovalChecker(),
            new NarrowingInInitializerChecker(),
            new ImplicitConversionInConditionChecker(),
            new ImplicitConversionInReturnChecker(),
            new ImplicitConversionInArgumentChecker(),
            new ImplicitConversionInOverloadChecker(),
            new ImplicitConversionInTemplateChecker(),
            new FunctionPointerCastChecker(),
            new ArrayToPointerCastChecker(),
            new ArrayDecayInArgChecker(),
            new PmfComparisonNonNullptrChecker(),
            new ShiftNegativeOperandChecker(),
            new ShiftOutOfRangeChecker(),
            new MixedEssentialTypesChecker(),
            new InappropriateOperandTypeChecker(),
            new CharTypeArithmeticChecker(),
            new NarrowingAssignmentChecker(),
            new CastToInappropriateTypeChecker(),
            new WiderEssentialTypeAssignmentChecker(),
            new PointerToIntegerCastChecker(),
            new IntegerToPointerCastChecker(),
            new CastRemovesConstChecker(),
            new IntegerNullPointerConstantChecker(),
            new SizeofSideEffectChecker(),
            new AssignmentResultUsedChecker(),
            new LogicalAndSideEffectChecker(),
            new InitializerSideEffectChecker(),
            new EvaluationOrderSideEffectChecker(),
            new ImplementationDefinedBehaviourChecker(),
            new UnspecifiedBehaviourChecker(),
            new FunctionStyleCastOnClassChecker(),
            new ReinterpretCastToPointerChecker(),
        };
        assertEquals(43, rules.length, "the rule catalogue of this test file covers 43 rules");
        for (AstChecker rule : rules) {
            assertTrue(rule.ruleId().matches("[a-z][a-z0-9-]*"),
                    "rule id should be kebab-case: " + rule.ruleId());
            List<Finding> findings = run(rule, "void f() { }");
            assertTrue(findings.isEmpty(),
                    "a rule must stay silent on an empty function: " + rule.ruleId()
                            + " -> " + findings);
        }
    }

    @Test
    @DisplayName("a rule reports the node it found and not the whole file")
    void findingsCarryTheRuleId() {
        List<Finding> findings = run(new ImplicitNarrowingConversionChecker(), """
                void f() {
                    int i = 3.5;
                    (void)i;
                }
                """);
        assertEquals(1, findings.size());
        Finding finding = findings.get(0);
        assertEquals("implicit-narrowing", finding.ruleId());
        assertTrue(finding.location() != null, "the finding must carry a location");
    }
}
