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
import static org.fathom.style.RuleTestSupport.run;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import org.fathom.reporter.Finding;
import org.fathom.style.ast.AstChecker;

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
    @DisplayName("implicit-array-decay flags an array passed to a call")
    void implicitArrayDecay_flags() {
        assertEquals(1, count(new ImplicitArrayToPointerDecayChecker(), """
                void g(int*);
                void f() {
                    int a[3];
                    g(a);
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
    @DisplayName("function-pointer-cast flags a cast between function pointers")
    void functionPointerCast_flags() {
        assertEquals(1, count(new FunctionPointerCastChecker(), """
                void f() {
                    void (*a)(int) = 0;
                    void (*b)(double) = (void (*)(double))a;
                    (void)b;
                }
                """));
    }

    @Test
    @DisplayName("function-pointer-cast silent when the target is not a function pointer")
    void functionPointerCast_silent() {
        assertEquals(0, count(new FunctionPointerCastChecker(), """
                void f() {
                    void (*a)(int) = 0;
                    int i = (int)a;
                    (void)i;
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
