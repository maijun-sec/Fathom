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
 * Tests for the cast family of the expression rules.
 *
 * <p>Every rule in this file gets two positive cases - two shapes the rule
 * has to report - and two negative cases - two shapes it has to leave alone.
 * The second case of each kind is a different shape of the same weakness, not
 * the first snippet with another name in it: a rule that fires on every node
 * of its kind passes the positive cases and fails the negative ones.</p>
 */
class ExpressionRulesCastTest {

    // ---------------------------- arrays and pointers ----------------------------

    @Test
    @DisplayName("array-decay-in-arg flags an array passed to a pointer parameter")
    void arrayDecayInArg_flagsAnArrayPassedToAPointerParameter() {
        assertEquals(1, count(new ArrayDecayInArgChecker(), """
                void g(int*);
                void f() {
                    int a[3];
                    g(a);
                }
                """));
    }

    @Test
    @DisplayName("array-decay-in-arg flags a two dimensional array passed to a pointer to row")
    void arrayDecayInArg_flagsAMultiDimensionalArrayArgument() {
        assertEquals(1, count(new ArrayDecayInArgChecker(), """
                void g(int (*p)[3]);
                void f() {
                    int a[2][3];
                    g(a);
                }
                """));
    }

    @Test
    @DisplayName("array-decay-in-arg silent when the parameter binds the array by reference")
    void arrayDecayInArg_silentWhenTheParameterIsAReference() {
        assertEquals(0, count(new ArrayDecayInArgChecker(), """
                void g(int (&r)[3]);
                void f() {
                    int a[3];
                    g(a);
                }
                """));
    }

    @Test
    @DisplayName("array-decay-in-arg silent when the argument is a pointer and not an array")
    void arrayDecayInArg_silentWhenTheArgumentIsAlreadyAPointer() {
        assertEquals(0, count(new ArrayDecayInArgChecker(), """
                void g(int*);
                void f() {
                    int a[3];
                    int* p = a;
                    g(p);
                }
                """));
    }

    @Test
    @DisplayName("array-to-pointer-cast flags an array cast to a pointer")
    void arrayToPointerCast_flagsAnArrayCastToAPointer() {
        assertEquals(1, count(new ArrayToPointerCastChecker(), """
                void f() {
                    int a[3];
                    int* p = (int*)a;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("array-to-pointer-cast flags a two dimensional array cast to a pointer to row")
    void arrayToPointerCast_flagsAMultiDimensionalArrayCast() {
        assertEquals(1, count(new ArrayToPointerCastChecker(), """
                void f() {
                    int a[2][3];
                    int (*p)[3] = (int (*)[3])a;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("array-to-pointer-cast flags a pointer cast to an array")
    void arrayToPointerCast_flagsAPointerCastToAnArray() {
        assertEquals(1, count(new ArrayToPointerCastChecker(), """
                void f(int* p) {
                    int* q = (int[3])p;
                    (void)q;
                }
                """));
    }

    @Test
    @DisplayName("array-to-pointer-cast silent when the target is a pointer to an array")
    void arrayToPointerCast_silentWhenTheTargetIsAPointerToAnArray() {
        assertEquals(0, count(new ArrayToPointerCastChecker(), """
                void f(int* p) {
                    int (*q)[3] = (int (*)[3])p;
                    (void)q;
                }
                """));
    }

    @Test
    @DisplayName("array-to-pointer-cast silent when neither side of the cast is an array")
    void arrayToPointerCast_silentWhenNoArrayIsInvolved() {
        assertEquals(0, count(new ArrayToPointerCastChecker(), """
                void f(int* q) {
                    int* p = (int*)q;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("array-to-pointer-cast silent when the array is cast to a non pointer type")
    void arrayToPointerCast_silentWhenTheArrayIsNotCastToAPointer() {
        assertEquals(0, count(new ArrayToPointerCastChecker(), """
                void f() {
                    int a[3];
                    int i = (int)a;
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("function-pointer-cast silent on a cast between two function pointer types")
    void functionPointerCast_silentOnACastBetweenFunctionPointers() {
        assertEquals(0, count(new FunctionPointerCastChecker(), """
                void f() {
                    void (*a)(int) = 0;
                    void (*b)(double) = (void (*)(double))a;
                }
                """), "the clause forbids a cast between a pointer to function and "
                        + "another type; two function pointers are not another type");
    }

    @Test
    @DisplayName("function-pointer-cast silent on a cast between two function pointers")
    void functionPointerCast_flagsACastFromATypedefedFunctionPointer() {
        assertEquals(0, count(new FunctionPointerCastChecker(), """
                typedef void (*Callback)(int);
                void f() {
                    Callback a = 0;
                    void (*b)(double) = (void (*)(double))a;
                }
                """));
    }

    @Test
    @DisplayName("function-pointer-cast flags a cast from a typedefed function pointer to an integer")
    void functionPointerCast_flagsACastFromATypedefedFunctionPointerToAnInteger() {
        assertEquals(1, count(new FunctionPointerCastChecker(), """
                typedef void (*Callback)(int);
                void f() {
                    Callback a = 0;
                    unsigned long n = (unsigned long)a;
                    (void)n;
                }
                """));
    }

    @Test
    @DisplayName("function-pointer-cast flags a cast from a pointer to data to a function pointer")
    void functionPointerCast_flagsACastFromADataPointerToAFunctionPointer() {
        assertEquals(1, count(new FunctionPointerCastChecker(), """
                void f(int* p) {
                    void (*b)(int) = (void (*)(int))p;
                }
                """));
    }

    @Test
    @DisplayName("function-pointer-cast flags a cast of a function pointer to another type")
    void functionPointerCast_flagsACastOfAFunctionPointerToAnotherType() {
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
    void functionPointerCast_silentWhenNeitherSideIsAFunctionPointer() {
        assertEquals(0, count(new FunctionPointerCastChecker(), """
                void f(int* p) {
                    void* q = (void*)p;
                    (void)q;
                }
                """));
    }

    // ---------------------------- the cast forms ----------------------------

    @Test
    @DisplayName("c-style-cast flags a C-style cast of a value")
    void cStyleCast_flagsACStyleCastOfAValue() {
        // No (void) cast here: it would be a second C-style cast.
        assertEquals(1, count(new CStyleCastChecker(), """
                void f(double d) {
                    int i = (int)d;
                }
                """));
    }

    @Test
    @DisplayName("c-style-cast flags a C-style cast of a pointer")
    void cStyleCast_flagsACStyleCastOfAPointer() {
        assertEquals(1, count(new CStyleCastChecker(), """
                void f(void* v) {
                    int* p = (int*)v;
                }
                """));
    }

    @Test
    @DisplayName("c-style-cast silent for a static_cast")
    void cStyleCast_silentForAStaticCast() {
        assertEquals(0, count(new CStyleCastChecker(), """
                void f(double d) {
                    int i = static_cast<int>(d);
                }
                """));
    }

    @Test
    @DisplayName("c-style-cast silent for a reinterpret_cast")
    void cStyleCast_silentForAReinterpretCast() {
        assertEquals(0, count(new CStyleCastChecker(), """
                void f(void* v) {
                    int* p = reinterpret_cast<int*>(v);
                }
                """));
    }

    @Test
    @DisplayName("const-cast flags a const_cast that takes the qualifier away")
    void constCast_flagsAConstCastThatRemovesConst() {
        assertEquals(1, count(new ConstCastChecker(), """
                void f(const char* s) {
                    char* p = const_cast<char*>(s);
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("const-cast flags a const_cast that only adds the qualifier")
    void constCast_flagsAConstCastThatAddsConst() {
        assertEquals(1, count(new ConstCastChecker(), """
                void f(char* s) {
                    const char* p = const_cast<const char*>(s);
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("const-cast silent for a C-style cast that takes the qualifier away")
    void constCast_silentForACStyleCastThatRemovesConst() {
        assertEquals(0, count(new ConstCastChecker(), """
                void f(const char* s) {
                    char* p = (char*)s;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("const-cast silent for a reinterpret_cast that takes the qualifier away")
    void constCast_silentForAReinterpretCastThatRemovesConst() {
        assertEquals(0, count(new ConstCastChecker(), """
                void f(const char* s) {
                    char* p = reinterpret_cast<char*>(s);
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("const-cast-removal flags a const_cast that drops the qualifier")
    void constCastRemoval_flagsAConstCastThatDropsTheQualifier() {
        assertEquals(1, count(new ConstCastRemovalChecker(), """
                void f() {
                    const char* s = "x";
                    char* p = const_cast<char*>(s);
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("const-cast-removal flags a const_cast on a reference")
    void constCastRemoval_flagsAConstCastOnAReference() {
        assertEquals(1, count(new ConstCastRemovalChecker(), """
                void f() {
                    const int ci = 1;
                    int& ri = const_cast<int&>(ci);
                    (void)ri;
                }
                """));
    }

    @Test
    @DisplayName("const-cast-removal silent when the const_cast only adds the qualifier")
    void constCastRemoval_silentWhenTheConstCastOnlyAddsTheQualifier() {
        assertEquals(0, count(new ConstCastRemovalChecker(), """
                void f(char* s) {
                    const char* p = const_cast<const char*>(s);
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("const-cast-removal silent for a C-style cast that drops the qualifier")
    void constCastRemoval_silentForACStyleCastThatDropsTheQualifier() {
        assertEquals(0, count(new ConstCastRemovalChecker(), """
                void f(const char* s) {
                    char* p = (char*)s;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("reinterpret-cast flags a reinterpret_cast that is not byte level")
    void reinterpretCast_flagsAReinterpretCastThatIsNotByteLevel() {
        assertEquals(1, count(new ReinterpretCastChecker(), """
                void f(void* p) {
                    int* q = reinterpret_cast<int*>(p);
                    (void)q;
                }
                """));
    }

    @Test
    @DisplayName("reinterpret-cast flags a reinterpret_cast to an integer")
    void reinterpretCast_flagsAReinterpretCastToAnInteger() {
        assertEquals(1, count(new ReinterpretCastChecker(), """
                void f(void* p) {
                    int i = reinterpret_cast<int>(p);
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("reinterpret-cast silent for a character target")
    void reinterpretCast_silentForACharacterTarget() {
        assertEquals(0, count(new ReinterpretCastChecker(), """
                void f(void* p) {
                    char c = reinterpret_cast<char>(p);
                    (void)c;
                }
                """));
    }

    @Test
    @DisplayName("reinterpret-cast silent for a static_cast")
    void reinterpretCast_silentForAStaticCast() {
        assertEquals(0, count(new ReinterpretCastChecker(), """
                void f(void* p) {
                    int* q = static_cast<int*>(p);
                    (void)q;
                }
                """));
    }

    @Test
    @DisplayName("reinterpret-cast-pointer flags a reinterpret_cast between pointer types")
    void reinterpretCastPointer_flagsAReinterpretCastBetweenPointers() {
        assertEquals(1, count(new ReinterpretCastOnPointerChecker(), """
                void f(void* p) {
                    int* q = reinterpret_cast<int*>(p);
                    (void)q;
                }
                """));
    }

    @Test
    @DisplayName("reinterpret-cast-pointer flags a reinterpret_cast to a function pointer")
    void reinterpretCastPointer_flagsAReinterpretCastToAFunctionPointer() {
        assertEquals(1, count(new ReinterpretCastOnPointerChecker(), """
                void f(int* ip) {
                    void (*fp)(int) = reinterpret_cast<void (*)(int)>(ip);
                    (void)fp;
                }
                """));
    }

    @Test
    @DisplayName("reinterpret-cast-pointer silent when the target is not a pointer")
    void reinterpretCastPointer_silentWhenTheTargetIsNotAPointer() {
        assertEquals(0, count(new ReinterpretCastOnPointerChecker(), """
                void f(void* p) {
                    int i = reinterpret_cast<int>(p);
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("reinterpret-cast-pointer silent when the source is not a pointer")
    void reinterpretCastPointer_silentWhenTheSourceIsNotAPointer() {
        assertEquals(0, count(new ReinterpretCastOnPointerChecker(), """
                void f() {
                    int i = 7;
                    void* p = reinterpret_cast<void*>(i);
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("reinterpret-cast-to-pointer flags a reinterpret_cast that produces a pointer")
    void reinterpretCastToPointer_flagsAReinterpretCastThatProducesAPointer() {
        assertEquals(1, count(new ReinterpretCastToPointerChecker(), """
                void f(void* p) {
                    int* q = reinterpret_cast<int*>(p);
                    (void)q;
                }
                """));
    }

    @Test
    @DisplayName("reinterpret-cast-to-pointer flags a reinterpret_cast to a pointer to pointer")
    void reinterpretCastToPointer_flagsAReinterpretCastToAPointerToPointer() {
        assertEquals(1, count(new ReinterpretCastToPointerChecker(), """
                void f(void* p) {
                    void** pp = reinterpret_cast<void**>(&p);
                    (void)pp;
                }
                """));
    }

    @Test
    @DisplayName("reinterpret-cast-to-pointer silent for a character target")
    void reinterpretCastToPointer_silentForACharacterTarget() {
        assertEquals(0, count(new ReinterpretCastToPointerChecker(), """
                void f(void* p) {
                    char c = reinterpret_cast<char>(p);
                    (void)c;
                }
                """));
    }

    @Test
    @DisplayName("reinterpret-cast-to-pointer silent for a static_cast")
    void reinterpretCastToPointer_silentForAStaticCast() {
        assertEquals(0, count(new ReinterpretCastToPointerChecker(), """
                void f(void* p) {
                    int* q = static_cast<int*>(p);
                    (void)q;
                }
                """));
    }

    @Test
    @DisplayName("static-cast-polymorphic flags a static_cast to a pointer to a polymorphic class")
    void staticCastPolymorphic_flagsAStaticCastToAPolymorphicClassPointer() {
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
    @DisplayName("static-cast-polymorphic flags a static_cast to a polymorphic class by value")
    void staticCastPolymorphic_flagsAStaticCastToAPolymorphicClass() {
        assertEquals(1, count(new StaticCastOnPolymorphicChecker(), """
                struct Base { virtual void f(); };
                struct Derived : Base { void f() override; };
                void g(Derived& d) {
                    Base b = static_cast<Base>(d);
                    (void)b;
                }
                """));
    }

    @Test
    @DisplayName("static-cast-polymorphic silent when the target is not a class")
    void staticCastPolymorphic_silentWhenTheTargetIsNotAClass() {
        assertEquals(0, count(new StaticCastOnPolymorphicChecker(), """
                void f(void* p) {
                    int* q = static_cast<int*>(p);
                    (void)q;
                }
                """));
    }

    @Test
    @DisplayName("static-cast-polymorphic silent for a reinterpret_cast to a polymorphic class")
    void staticCastPolymorphic_silentForANonStaticCast() {
        assertEquals(0, count(new StaticCastOnPolymorphicChecker(), """
                struct Base { virtual void f(); };
                void f(void* p) {
                    Base* b = reinterpret_cast<Base*>(p);
                    (void)b;
                }
                """));
    }

    @Test
    @DisplayName("function-style-cast-on-class flags the functional notation on a class")
    void functionStyleCastOnClass_flagsTheFunctionalNotationOnAClass() {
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
    @DisplayName("function-style-cast-on-class flags the functional notation from one class to another")
    void functionStyleCastOnClass_flagsAClassToClassFunctionalCast() {
        assertEquals(1, count(new FunctionStyleCastOnClassChecker(), """
                struct Point {
                    int x;
                    Point(int v) : x(v) { }
                };
                struct Vec {
                    int x;
                    Vec(int v) : x(v) { }
                };
                void f(Point p) {
                    Vec v = Vec(p);
                    (void)v;
                }
                """));
    }

    @Test
    @DisplayName("function-style-cast-on-class silent for brace initialisation of a class")
    void functionStyleCastOnClass_silentForBraceInitialisation() {
        assertEquals(0, count(new FunctionStyleCastOnClassChecker(), """
                struct Point {
                    int x;
                    Point(int v) : x(v) { }
                };
                void f() {
                    Point p = Point{1};
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("function-style-cast-on-class silent for the functional notation on a builtin type")
    void functionStyleCastOnClass_silentForTheFunctionalNotationOnABuiltinType() {
        assertEquals(0, count(new FunctionStyleCastOnClassChecker(), """
                void f() {
                    int i = int(3.5);
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("function-style-cast-on-class silent for a named cast to a class")
    void functionStyleCastOnClass_silentForANamedCastToAClass() {
        assertEquals(0, count(new FunctionStyleCastOnClassChecker(), """
                struct Point {
                    int x;
                    Point(int v) : x(v) { }
                };
                void f() {
                    Point p = static_cast<Point>(1);
                    (void)p;
                }
                """));
    }

    // ---------------------------- qualified and essential types ----------------------------

    @Test
    @DisplayName("cast-removes-const flags a cast that drops the const qualifier")
    void castRemovesConst_flagsACastThatDropsConst() {
        assertEquals(1, count(new CastRemovesConstChecker(), """
                void f() {
                    const char* s = "x";
                    char* p = (char*)s;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("cast-removes-const flags a cast that drops the volatile qualifier")
    void castRemovesConst_flagsACastThatDropsVolatile() {
        assertEquals(1, count(new CastRemovesConstChecker(), """
                void f() {
                    volatile int v = 1;
                    int i = (int)v;
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("cast-removes-const silent when the target keeps the qualifier")
    void castRemovesConst_silentWhenTheTargetKeepsTheQualifier() {
        assertEquals(0, count(new CastRemovesConstChecker(), """
                void f(const char* s) {
                    const char* p = (const char*)s;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("cast-removes-const silent for a cast to void")
    void castRemovesConst_silentForACastToVoid() {
        assertEquals(0, count(new CastRemovesConstChecker(), """
                void f(const char* s) {
                    (void)s;
                }
                """));
    }

    @Test
    @DisplayName("cast-removes-const silent when the name of the type holds the letters of a qualifier")
    void castRemovesConst_silentWhenTheNameOfTheTypeHoldsTheLettersOfAQualifier() {
        assertEquals(0, count(new CastRemovesConstChecker(), """
                struct constant {
                    int x;
                };
                void f() {
                    constant c;
                    int i = (int)c;
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("cast-to-inappropriate-type flags a floating value cast to an integer")
    void castToInappropriateType_flagsAFloatingValueCastToAnInteger() {
        assertEquals(1, count(new CastToInappropriateTypeChecker(), """
                void f(double d) {
                    int i = (int)d;
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("cast-to-inappropriate-type flags an integer cast to a floating type")
    void castToInappropriateType_flagsAnIntegerCastToAFloatingType() {
        assertEquals(1, count(new CastToInappropriateTypeChecker(), """
                void f(int i) {
                    double d = (double)i;
                    (void)d;
                }
                """));
    }

    @Test
    @DisplayName("cast-to-inappropriate-type silent when a character is widened to an integer")
    void castToInappropriateType_silentWhenACharacterIsWidened() {
        assertEquals(0, count(new CastToInappropriateTypeChecker(), """
                void f() {
                    char c = 'a';
                    int j = (int)c;
                    (void)j;
                }
                """));
    }

    @Test
    @DisplayName("cast-to-inappropriate-type silent for a cast within one number kind")
    void castToInappropriateType_silentForACastWithinOneNumberKind() {
        assertEquals(0, count(new CastToInappropriateTypeChecker(), """
                void f(double d) {
                    float g = (float)d;
                    (void)g;
                }
                """));
    }

    @Test
    @DisplayName("integer-to-pointer-cast flags an integer cast to a pointer")
    void integerToPointerCast_flagsAnIntegerCastToAPointer() {
        assertEquals(1, count(new IntegerToPointerCastChecker(), """
                void f() {
                    int i = 1;
                    int* p = (int*)i;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("integer-to-pointer-cast flags a character cast to a pointer")
    void integerToPointerCast_flagsACharacterCastToAPointer() {
        assertEquals(1, count(new IntegerToPointerCastChecker(), """
                void f() {
                    char c = 'a';
                    void* p = (void*)c;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("integer-to-pointer-cast flags an enumerated value cast to a pointer")
    void integerToPointerCast_flagsAnEnumeratedValueCastToAPointer() {
        assertEquals(1, count(new IntegerToPointerCastChecker(), """
                enum E { A };
                void f() {
                    E e = A;
                    int* p = (int*)e;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("integer-to-pointer-cast silent when the source is a floating value")
    void integerToPointerCast_silentWhenTheSourceIsFloating() {
        assertEquals(0, count(new IntegerToPointerCastChecker(), """
                void f() {
                    double d = 1.5;
                    void* p = (void*)d;
                    (void)p;
                }
                """));
    }

    @Test
    @DisplayName("integer-to-pointer-cast silent for the reverse direction")
    void integerToPointerCast_silentForTheReverseDirection() {
        assertEquals(0, count(new IntegerToPointerCastChecker(), """
                void f(int* q) {
                    int i = (int)q;
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("pointer-to-integer-cast flags a pointer cast to an integer")
    void pointerToIntegerCast_flagsAPointerCastToAnInteger() {
        assertEquals(1, count(new PointerToIntegerCastChecker(), """
                void f(int* p) {
                    int i = (int)p;
                    (void)i;
                }
                """));
    }

    @Test
    @DisplayName("pointer-to-integer-cast flags a pointer cast to a character")
    void pointerToIntegerCast_flagsAPointerCastToACharacter() {
        assertEquals(1, count(new PointerToIntegerCastChecker(), """
                void f(void* p) {
                    char c = (char)p;
                    (void)c;
                }
                """));
    }

    @Test
    @DisplayName("pointer-to-integer-cast flags a pointer cast to an enumerated type")
    void pointerToIntegerCast_flagsAPointerCastToAnEnumeratedType() {
        assertEquals(1, count(new PointerToIntegerCastChecker(), """
                enum E { A };
                void f(int* p) {
                    E e = (E)p;
                    (void)e;
                }
                """));
    }

    @Test
    @DisplayName("pointer-to-integer-cast silent when the target is a floating type")
    void pointerToIntegerCast_silentWhenTheTargetIsFloating() {
        assertEquals(0, count(new PointerToIntegerCastChecker(), """
                void f(int* p) {
                    double d = (double)p;
                    (void)d;
                }
                """));
    }

    @Test
    @DisplayName("pointer-to-integer-cast silent when the source is not a pointer")
    void pointerToIntegerCast_silentWhenTheSourceIsNotAPointer() {
        assertEquals(0, count(new PointerToIntegerCastChecker(), """
                void f() {
                    double d = 1.5;
                    int i = (int)d;
                    (void)i;
                }
                """));
    }
}
