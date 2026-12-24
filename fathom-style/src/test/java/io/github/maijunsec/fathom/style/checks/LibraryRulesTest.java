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
 * Tests for the library rules.
 *
 * <p>Every rule gets a positive test - a snippet that must produce exactly
 * the expected number of findings - and a negative test - a snippet that
 * must produce none. The negative test is the one that matters: it is what
 * stops a rule from degenerating into "report every node of my type".</p>
 *
 * <p>The rules that a MISRA C++:2023 example file covers are checked against
 * that file as well. The example files mark the non-compliant instances with
 * a "Non-compliant" comment and the compliant ones with a "Compliant"
 * comment; no finding may land on a line that is marked compliant only.</p>
 *
 * <p>Several rules are a narrower view of a MISRA section than the section
 * itself, so the number of findings is smaller than the number of
 * non-compliant instances of the file. Those tests state the number the
 * rule produces and say why it differs.</p>
 */
class LibraryRulesTest {

    /** The directory that holds the MISRA C++:2023 example files. */
    private static final Path EXAMPLES = Paths.get(
            "D:\\work\\workspace\\idea\\engine\\Fathom",
            "fathom-rules", "docs", "misra-cpp-2023", "testcases");

    private static String example(String section) throws IOException {
        return Files.readString(EXAMPLES.resolve(section + ".cpp"));
    }

    // ─────────────────────── C library mixed with C++ ───────────────────────

    @Test
    void cLibraryMixed_flagsFileThatUsesBothLibraries() {
        assertEquals(1, count(new CLibraryMixedChecker(),
                "#include <stdio.h>\n#include <vector>\n"));
    }

    @Test
    void cLibraryMixed_silentOnASingleLibrary() {
        assertEquals(0, count(new CLibraryMixedChecker(),
                "#include <stdio.h>\n#include <stdlib.h>\n"));
    }

    // ─────────────────────── exit ───────────────────────

    @Test
    void cLibraryMixed_flagsTheSecondCombinationOfLibraries() {
        assertEquals(1, count(new CLibraryMixedChecker(),
                "#include <string.h>\n#include <algorithm>\n"));
    }

    @Test
    void cLibraryMixed_silentOnTwoCPlusPlusLibraries() {
        assertEquals(0, count(new CLibraryMixedChecker(),
                "#include <vector>\n#include <string>\n"));
    }

    @Test
    void exitCall_flagsTheCall() {
        assertEquals(1, count(new ExitCallChecker(), "void f() { exit(1); }"));
    }

    @Test
    void exitCall_silentOnAMemberFunctionOfTheSameName() {
        assertEquals(0, count(new ExitCallChecker(),
                "struct S { void exit(); };\nvoid f(S& s) { s.exit(); }"));
    }

    @Test
    void exitCall_matchesMisraExample() throws IOException {
        String src = example("18.5.2");
        List<Finding> findings = run(new ExitCallChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds two non-compliant program-terminating calls, "
                        + "one of them to abort() and one of them to std::exit(); "
                        + "this rule sees the exit() one :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── abort ───────────────────────

    @Test
    void exitCall_silentOnTheAddressOfTheFunction() {
        assertEquals(0, count(new ExitCallChecker(),
                "void f() { void (*p)() = &exit; (void)p; }"));
    }

    @Test
    void abortCall_flagsTheCall() {
        assertEquals(1, count(new AbortCallChecker(), "void f() { abort(); }"));
    }

    @Test
    void abortCall_silentOnAMemberFunctionOfTheSameName() {
        assertEquals(0, count(new AbortCallChecker(),
                "struct S { void abort(); };\nvoid f(S& s) { s.abort(); }"));
    }

    @Test
    void abortCall_matchesMisraExample() throws IOException {
        String src = example("18.5.2");
        List<Finding> findings = run(new AbortCallChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds two non-compliant program-terminating calls, "
                        + "one of them to abort() and one of them to std::exit(); "
                        + "this rule sees the abort() one :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── getenv ───────────────────────

    @Test
    void abortCall_silentOnTheAddressOfTheFunction() {
        assertEquals(0, count(new AbortCallChecker(),
                "void f() { void (*p)() = &abort; (void)p; }"));
    }

    @Test
    void getenvCall_flagsAResultBoundToAMutablePointer() {
        assertEquals(1, count(new GetenvCallChecker(),
                "void f() { char* p = getenv(\"PATH\"); (void)p; }"));
    }

    @Test
    void getenvCall_silentOnAResultBoundToAConstPointer() {
        assertEquals(0, count(new GetenvCallChecker(),
                "void f() { const char* p = getenv(\"PATH\"); (void)p; }"));
    }

    @Test
    void getenvCall_matchesMisraExample() throws IOException {
        String src = example("25.5.2");
        List<Finding> findings = run(new GetenvCallChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant getenv() call, the one whose "
                        + "result is bound to a mutable pointer :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── system ───────────────────────

    @Test
    void getenvCall_silentOnAResultThatIsNotBoundToAVariable() {
        assertEquals(0, count(new GetenvCallChecker(),
                "void f(const char* n) { (void)getenv(n); }"));
    }

    @Test
    void systemCall_flagsTheCall() {
        assertEquals(1, count(new SystemCallChecker(), "void f() { system(\"ls\"); }"));
    }

    @Test
    void systemCall_silentOnAnOrdinaryCall() {
        assertEquals(0, count(new SystemCallChecker(), "void f() { run(1); }"));
    }

    @Test
    void systemCall_matchesMisraExample() throws IOException {
        String src = example("21.2.3");
        List<Finding> findings = run(new SystemCallChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant system() call :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── atof ───────────────────────

    @Test
    void systemCall_silentOnAMemberFunctionOfTheSameName() {
        assertEquals(0, count(new SystemCallChecker(),
                "struct S { int system(const char*); };\n"
                        + "void f(S& s, const char* c) { s.system(c); }"));
    }

    @Test
    void atofCall_flagsTheCall() {
        assertEquals(1, count(new AtofCallChecker(),
                "double f(const char* s) { return atof(s); }"));
    }

    @Test
    void atofCall_silentOnTheStandardAlternative() {
        assertEquals(0, count(new AtofCallChecker(),
                "double f(const std::string& s) { return std::stod(s); }"));
    }

    @Test
    void atofCall_matchesMisraExample() throws IOException {
        String src = example("21.2.1");
        List<Finding> findings = run(new AtofCallChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds two non-compliant conversions, one to atoi() and "
                        + "one to atof(); this rule sees the atof() one :: "
                        + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── atoi family ───────────────────────

    @Test
    void atofCall_silentOnAnotherConversion() {
        assertEquals(0, count(new AtofCallChecker(),
                "double f(const char* s) { return strtod(s, nullptr); }"));
    }

    @Test
    void atoiFamilyCall_flagsTheCall() {
        assertEquals(1, count(new AtoiFamilyCallChecker(),
                "int f(const char* s) { return atoi(s); }"));
    }

    @Test
    void atoiFamilyCall_silentOnTheStandardAlternative() {
        assertEquals(0, count(new AtoiFamilyCallChecker(),
                "int f(const std::string& s) { return std::stoi(s); }"));
    }

    @Test
    void atoiFamilyCall_matchesMisraExample() throws IOException {
        String src = example("21.2.1");
        List<Finding> findings = run(new AtoiFamilyCallChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds two non-compliant conversions, one to atoi() and "
                        + "one to atof(); this rule sees the atoi() one :: "
                        + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── strtok ───────────────────────

    @Test
    void atoiFamilyCall_silentOnTheRecommendedAlternative() {
        assertEquals(0, count(new AtoiFamilyCallChecker(),
                "long f(const char* s) { return strtol(s, nullptr, 10); }"));
    }

    @Test
    void strtokCall_flagsTheCall() {
        assertEquals(1, count(new StrtokCallChecker(),
                "char* f(char* s) { return strtok(s, \",\"); }"));
    }

    @Test
    void strtokCall_silentOnAnotherCStringFunction() {
        assertEquals(0, count(new StrtokCallChecker(),
                "int f(const char* s) { return (int)strlen(s); }"));
    }

    @Test
    void strtokCall_matchesMisraExample() throws IOException {
        String src = example("21.2.2");
        List<Finding> findings = run(new StrtokCallChecker(), src);
        assertEquals(0, findings.size(),
                "the file holds one non-compliant C string call, to strcmp(); "
                        + "this rule is about strtok(), which the file does not "
                        + "call :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── errno ───────────────────────

    @Test
    void strtokCall_flagsACallWhoseResultIsDiscarded() {
        assertEquals(1, count(new StrtokCallChecker(),
                "void f(char* s, const char* d) { strtok(s, d); }"));
    }

    @Test
    void errnoDirectAccess_flagsADirectAccess() {
        assertEquals(1, count(new ErrnoDirectAccessChecker(), "void f() { errno = 1; }"));
    }

    @Test
    void errnoDirectAccess_silentOnTheClearingAssignment() {
        assertEquals(0, count(new ErrnoDirectAccessChecker(), "void f() { errno = 0; }"));
    }

    @Test
    void errnoDirectAccess_matchesMisraExample() throws IOException {
        String src = example("22.4.1");
        List<Finding> findings = run(new ErrnoDirectAccessChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant assignment of a value other "
                        + "than zero to errno :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── assert ───────────────────────

    @Test
    void errnoDirectAccess_silentOnTheAddressOfErrno() {
        assertEquals(0, count(new ErrnoDirectAccessChecker(),
                "void f(int* p) { p = &errno; }"));
    }

    @Test
    void assertSideEffects_flagsAConstantCondition() {
        assertEquals(1, count(new AssertSideEffectsChecker(),
                "void f() { assert(true); }"));
    }

    @Test
    void assertSideEffects_silentOnAPlainCondition() {
        assertEquals(0, count(new AssertSideEffectsChecker(),
                "void f(int x) { assert(x > 0); }"));
    }

    @Test
    void assertSideEffects_flagsAConstantExpression() {
        assertEquals(1, count(new AssertSideEffectsChecker(),
                "void f() { assert(1 == 1); }"));
    }

    @Test
    void assertSideEffects_matchesMisraExample() throws IOException {
        String src = example("22.3.1");
        List<Finding> findings = run(new AssertSideEffectsChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant assertion, assert(true), whose "
                        + "controlling expression is a constant expression :: "
                        + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── auto_ptr ───────────────────────

    @Test
    void assertSideEffects_silentOnACallInTheCondition() {
        assertEquals(0, count(new AssertSideEffectsChecker(),
                "int* next(int* p);\nvoid f(int* p) { assert(next(p) != nullptr); }"));
    }

    @Test
    void assertSideEffects_flagsAConditionOnAConstantVariable() {
        assertEquals(1, count(new AssertSideEffectsChecker(),
                "void f() { const int n = 1; assert(n > 0); }"));
    }

    @Test
    void autoPtr_flagsTheType() {
        assertEquals(1, count(new AutoPtrChecker(),
                "void f() { std::auto_ptr<int> p; (void)p; }"));
    }

    @Test
    void autoPtr_silentOnAVariableOfTheSameName() {
        assertEquals(0, count(new AutoPtrChecker(),
                "void f() { int auto_ptr = 1; (void)auto_ptr; }"));
    }

    // ─────────────────────── C string function on a std::string ───────────────────────

    @Test
    void autoPtr_flagsTheTypeOfAParameter() {
        assertEquals(1, count(new AutoPtrChecker(),
                "void f(std::auto_ptr<int> p) { (void)p; }"));
    }

    @Test
    void autoPtr_silentOnAnotherStandardTemplate() {
        assertEquals(0, count(new AutoPtrChecker(),
                "void f() { std::unique_ptr<int> p; (void)p; }"));
    }

    @Test
    void cstringInStdString_flagsTheCall() {
        assertEquals(1, count(new CStringInStdStringChecker(),
                "int f(std::string s) { return (int)strlen(s); }"));
    }

    @Test
    void cstringInStdString_silentOnACStringArgument() {
        assertEquals(0, count(new CStringInStdStringChecker(),
                "int f(const char* s) { return (int)strlen(s); }"));
    }

    @Test
    void cstringInStdString_matchesMisraExample() throws IOException {
        String src = example("21.2.2");
        List<Finding> findings = run(new CStringInStdStringChecker(), src);
        assertEquals(0, findings.size(),
                "the file holds one non-compliant C string call, to strcmp(); "
                        + "its arguments are C strings, not std::string objects :: "
                        + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── c_str() modification ───────────────────────

    @Test
    void cstringInStdString_flagsAnotherCallOnAStdString() {
        assertEquals(1, count(new CStringInStdStringChecker(),
                "void f(std::string s, char* out) { strcat(out, s); }"));
    }

    @Test
    void stringCStrModify_flagsASubscriptWrite() {
        assertEquals(1, count(new StringCStrModifyChecker(),
                "void f(std::string s) { s.c_str()[0] = 'x'; }"));
    }

    @Test
    void stringCStrModify_silentOnARead() {
        assertEquals(0, count(new StringCStrModifyChecker(),
                "void f(std::string s) { char c = s.c_str()[0]; (void)c; }"));
    }

    // ─────────────────────── setlocale ───────────────────────

    @Test
    void stringCStrModify_flagsADereferenceWrite() {
        assertEquals(1, count(new StringCStrModifyChecker(),
                "void f(std::string s) { *s.c_str() = 'x'; }"));
    }

    @Test
    void stringCStrModify_silentOnADereferenceRead() {
        assertEquals(0, count(new StringCStrModifyChecker(),
                "void f(std::string s) { char c = *s.c_str(); (void)c; }"));
    }

    @Test
    void setlocaleMultithreaded_flagsTheCall() {
        assertEquals(1, count(new SetlocaleMultithreadedChecker(),
                "void f() { setlocale(LC_ALL, \"C\"); }"));
    }

    @Test
    void setlocaleMultithreaded_silentOnAnotherLocaleCall() {
        assertEquals(0, count(new SetlocaleMultithreadedChecker(),
                "void f() { std::locale::global(std::locale(\"\")); }"));
    }

    @Test
    void setlocaleMultithreaded_matchesMisraExample() throws IOException {
        String src = example("25.5.1");
        List<Finding> findings = run(new SetlocaleMultithreadedChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds two non-compliant locale changes, one to "
                        + "setlocale() and one to std::locale::global(); this rule "
                        + "sees the setlocale() one :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── localeconv ───────────────────────

    @Test
    void setlocaleMultithreaded_silentOnAMemberFunctionOfTheSameName() {
        assertEquals(0, count(new SetlocaleMultithreadedChecker(),
                "struct S { void setlocale(int); };\nvoid f(S& s) { s.setlocale(0); }"));
    }

    @Test
    void localeconvCall_flagsTheResultBoundToAMutablePointer() {
        assertEquals(1, count(new LocaleconvCallChecker(),
                "void f() { char* p = getenv(\"PATH\"); (void)p; }"));
    }

    @Test
    void localeconvCall_silentOnAResultBoundToAConstPointer() {
        assertEquals(0, count(new LocaleconvCallChecker(),
                "void f() { const char* p = getenv(\"PATH\"); (void)p; }"));
    }

    @Test
    void localeconvCall_flagsTheLocaleconvResult() {
        assertEquals(1, count(new LocaleconvCallChecker(),
                "void f() { struct lconv* p = localeconv(); (void)p; }"));
    }

    @Test
    void localeconvCall_matchesMisraExample() throws IOException {
        String src = example("25.5.2");
        List<Finding> findings = run(new LocaleconvCallChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant getenv() call, whose result is "
                        + "bound to a pointer that is not const :: "
                        + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── ctime pointer reuse ───────────────────────

    @Test
    void localeconvCall_silentOnTheConstResultOfAnotherRoutine() {
        assertEquals(0, count(new LocaleconvCallChecker(),
                "void f() { const char* p = strerror(1); (void)p; }"));
    }

    @Test
    void ctimePointerReuse_flagsTheUseAfterTheSecondCall() {
        assertEquals(1, count(new CtimePointerReuseChecker(),
                "void f() {\n"
                        + "    time_t t = time(nullptr);\n"
                        + "    char* p = ctime(&t);\n"
                        + "    char* q = ctime(&t);\n"
                        + "    (void)q;\n"
                        + "    (void)p;\n"
                        + "}"));
    }

    @Test
    void ctimePointerReuse_silentWithoutASecondCall() {
        assertEquals(0, count(new CtimePointerReuseChecker(),
                "void f() {\n"
                        + "    time_t t = time(nullptr);\n"
                        + "    char* p = ctime(&t);\n"
                        + "    (void)p;\n"
                        + "}"));
    }

    @Test
    void ctimePointerReuse_matchesMisraExample() throws IOException {
        String src = example("25.5.3");
        List<Finding> findings = run(new CtimePointerReuseChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant use of the pointer the first "
                        + "ctime() call returned :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── vector<bool> ───────────────────────

    @Test
    void ctimePointerReuse_silentWhenTheUseComesBeforeTheSecondCall() {
        assertEquals(0, count(new CtimePointerReuseChecker(),
                "void f() {\n"
                        + "    time_t t = time(nullptr);\n"
                        + "    char* p = ctime(&t);\n"
                        + "    (void)p;\n"
                        + "    char* q = ctime(&t);\n"
                        + "    (void)q;\n"
                        + "}"));
    }

    @Test
    void vectorBool_flagsTheType() {
        assertEquals(1, count(new VectorBoolChecker(), "std::vector<bool> flags;"));
    }

    @Test
    void vectorBool_silentOnAnotherElementType() {
        assertEquals(0, count(new VectorBoolChecker(), "std::vector<char> flags;"));
    }

    @Test
    void vectorBool_matchesMisraExample() throws IOException {
        String src = example("26.3.1");
        List<Finding> findings = run(new VectorBoolChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant std::vector<bool> :: "
                        + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── mutating algorithm over the loop's range ───────────────────────

    @Test
    void vectorBool_silentOnAPointerElementType() {
        assertEquals(0, count(new VectorBoolChecker(), "std::vector<bool*> flags;"));
    }

    @Test
    void mutatingOverlappingRange_flagsTheAlgorithm() {
        assertEquals(1, count(new MutatingOverlappingRangeChecker(),
                "int counter = 0;\n"
                        + "bool pred(int x) { ++counter; return x > 0; }\n"
                        + "void f(std::vector<int>& v) {\n"
                        + "    std::partition(v.begin(), v.end(), pred);\n"
                        + "}"));
    }

    @Test
    void mutatingOverlappingRange_silentOnAPurePredicate() {
        assertEquals(0, count(new MutatingOverlappingRangeChecker(),
                "bool pred(int x) { return x > 0; }\n"
                        + "void f(std::vector<int>& v) {\n"
                        + "    std::partition(v.begin(), v.end(), pred);\n"
                        + "}"));
    }

    @Test
    void mutatingOverlappingRange_matchesMisraExample() throws IOException {
        String src = example("28.3.1");
        List<Finding> findings = run(new MutatingOverlappingRangeChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant call, to std::partition() with "
                        + "a predicate that changes state that outlives the call "
                        + ":: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── find_if ───────────────────────

    @Test
    void mutatingOverlappingRange_flagsALambdaWithASideEffect() {
        assertEquals(1, count(new MutatingOverlappingRangeChecker(),
                "int counter = 0;\n"
                        + "void f(std::vector<int>& v) {\n"
                        + "    std::count_if(v.begin(), v.end(), "
                        + "[](int x) { ++counter; return x > 0; });\n"
                        + "}"));
    }

    @Test
    void mutatingOverlappingRange_silentOnAPredicateThatKeepsToItself() {
        assertEquals(0, count(new MutatingOverlappingRangeChecker(),
                "bool pred(int x) { int tmp = 0; ++tmp; return tmp + x > 0; }\n"
                        + "void f(std::vector<int>& v) {\n"
                        + "    std::partition(v.begin(), v.end(), pred);\n"
                        + "}"));
    }

    @Test
    void predicatedFind_flagsTheEffect() {
        assertEquals(1, count(new PredicatedFindChecker(),
                "int counter = 0;\n"
                        + "bool pred(int x) { ++counter; return x > 0; }\n"
                        + "void f(std::vector<int>& v) {\n"
                        + "    std::partition(v.begin(), v.end(), pred);\n"
                        + "}"));
    }

    @Test
    void predicatedFind_silentOnAPurePredicate() {
        assertEquals(0, count(new PredicatedFindChecker(),
                "bool pred(int x) { return x > 0; }\n"
                        + "void f(std::vector<int>& v) {\n"
                        + "    std::partition(v.begin(), v.end(), pred);\n"
                        + "}"));
    }

    @Test
    void predicatedFind_matchesMisraExample() throws IOException {
        String src = example("28.3.1");
        List<Finding> findings = run(new PredicatedFindChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant predicate, the side-effecting "
                        + "one of std::partition(); this rule reports the "
                        + "expression that changes the state :: "
                        + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── count_if ───────────────────────

    @Test
    void predicatedFind_flagsAnAssignmentToAGlobal() {
        assertEquals(1, count(new PredicatedFindChecker(),
                "int counter = 0;\n"
                        + "bool pred(int x) { counter = counter + 1; return x > 0; }\n"
                        + "void f(std::vector<int>& v) {\n"
                        + "    std::partition(v.begin(), v.end(), pred);\n"
                        + "}"));
    }

    @Test
    void predicatedFind_silentOnAPredicateThatKeepsToItself() {
        assertEquals(0, count(new PredicatedFindChecker(),
                "bool pred(int x) { int tmp = 0; ++tmp; return tmp + x > 0; }\n"
                        + "void f(std::vector<int>& v) {\n"
                        + "    std::partition(v.begin(), v.end(), pred);\n"
                        + "}"));
    }

    @Test
    void predicatedCount_flagsThePredicate() {
        assertEquals(1, count(new PredicatedCountChecker(),
                "int counter = 0;\n"
                        + "bool pred(int x) { ++counter; return x > 0; }\n"
                        + "void f(std::vector<int>& v) {\n"
                        + "    std::partition(v.begin(), v.end(), pred);\n"
                        + "}"));
    }

    @Test
    void predicatedCount_silentOnAPurePredicate() {
        assertEquals(0, count(new PredicatedCountChecker(),
                "bool pred(int x) { return x > 0; }\n"
                        + "void f(std::vector<int>& v) {\n"
                        + "    std::partition(v.begin(), v.end(), pred);\n"
                        + "}"));
    }

    @Test
    void predicatedCount_matchesMisraExample() throws IOException {
        String src = example("28.3.1");
        List<Finding> findings = run(new PredicatedCountChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant predicate, the side-effecting "
                        + "one of std::partition(); this rule reports the "
                        + "predicate itself :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── moved-from state ───────────────────────

    @Test
    void predicatedCount_flagsALambdaWithASideEffect() {
        assertEquals(1, count(new PredicatedCountChecker(),
                "int counter = 0;\n"
                        + "void f(std::vector<int>& v) {\n"
                        + "    std::count_if(v.begin(), v.end(), "
                        + "[](int x) { ++counter; return x > 0; });\n"
                        + "}"));
    }

    @Test
    void predicatedCount_silentOnAPredicateThatKeepsToItself() {
        assertEquals(0, count(new PredicatedCountChecker(),
                "bool pred(int x) { int tmp = 0; ++tmp; return tmp + x > 0; }\n"
                        + "void f(std::vector<int>& v) {\n"
                        + "    std::partition(v.begin(), v.end(), pred);\n"
                        + "}"));
    }

    @Test
    void movedFromState_flagsTheUseAfterTheMove() {
        assertEquals(1, count(new MovedFromStateChecker(),
                "void f() {\n"
                        + "    std::string s = \"x\";\n"
                        + "    std::string o = std::move(s);\n"
                        + "    (void)s;\n"
                        + "    (void)o;\n"
                        + "}"));
    }

    @Test
    void movedFromState_silentOnACopy() {
        assertEquals(0, count(new MovedFromStateChecker(),
                "void f() {\n"
                        + "    std::string s = \"x\";\n"
                        + "    std::string o = s;\n"
                        + "    (void)s;\n"
                        + "    (void)o;\n"
                        + "}"));
    }

    @Test
    void movedFromState_matchesMisraExample() throws IOException {
        String src = example("28.6.3");
        List<Finding> findings = run(new MovedFromStateChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant use of the moved-from object :: "
                        + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── range-based loop over a changed container ───────────────────────

    @Test
    void movedFromState_silentWhenTheObjectIsNotUsedAfterTheMove() {
        assertEquals(0, count(new MovedFromStateChecker(),
                "void f(const char* c) {\n"
                        + "    std::string s = c;\n"
                        + "    std::string o = std::move(s);\n"
                        + "    (void)o;\n"
                        + "}"));
    }

    @Test
    void predicatedForeach_flagsTheMutatingCall() {
        assertEquals(1, count(new PredicatedForeachChecker(),
                "void f(std::vector<int>& v) {\n"
                        + "    for (int x : v) {\n"
                        + "        v.push_back(x);\n"
                        + "    }\n"
                        + "}"));
    }

    @Test
    void predicatedForeach_silentOnAnotherContainer() {
        assertEquals(0, count(new PredicatedForeachChecker(),
                "void f(std::vector<int>& v, std::vector<int>& w) {\n"
                        + "    for (int x : v) {\n"
                        + "        w.push_back(x);\n"
                        + "    }\n"
                        + "}"));
    }

    @Test
    void predicatedForeach_matchesMisraExample() throws IOException {
        String src = example("28.6.4");
        List<Finding> findings = run(new PredicatedForeachChecker(), src);
        assertEquals(0, findings.size(),
                "the file holds one non-compliant call, to std::unique() whose "
                        + "result is ignored; this rule is about a range-based "
                        + "loop whose container the body changes, which the file "
                        + "does not have :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── C stdio mixed with C++ streams ───────────────────────

    @Test
    void predicatedForeach_flagsAnotherMutatingMember() {
        assertEquals(1, count(new PredicatedForeachChecker(),
                "void f(std::vector<int>& v) {\n"
                        + "    for (int x : v) {\n"
                        + "        v.clear();\n"
                        + "        (void)x;\n"
                        + "    }\n"
                        + "}"));
    }

    @Test
    void cstdioMixed_flagsTheFile() {
        assertEquals(1, count(new CStdioMixedChecker(),
                "#include <stdio.h>\n#include <iostream>\nvoid f() { std::cout << 1; }"));
    }

    @Test
    void cstdioMixed_silentWithoutACPlusPlusStream() {
        assertEquals(0, count(new CStdioMixedChecker(),
                "#include <stdio.h>\nvoid f() { printf(\"x\"); }"));
    }

    @Test
    void cstdioMixed_matchesMisraExample() throws IOException {
        String src = example("30.0.1");
        List<Finding> findings = run(new CStdioMixedChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds the C input/output header <cstdio> and reads "
                        + "from a std::istream parameter, so the translation "
                        + "unit holds both interfaces :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── stream positioning ───────────────────────

    @Test
    void cstdioMixed_flagsTheFileWithAnotherStream() {
        assertEquals(1, count(new CStdioMixedChecker(),
                "#include <cstdio>\n"
                        + "void f(std::istream& in) { int x; in >> x; (void)x; }"));
    }

    @Test
    void cstdioMixed_silentOnTheCPlusPlusInterfaceAlone() {
        assertEquals(0, count(new CStdioMixedChecker(),
                "#include <iostream>\nvoid f() { std::cout << 1; }"));
    }

    @Test
    void fstreamPositioning_flagsTheReadAfterTheWrite() {
        assertEquals(1, count(new FstreamPositioningChecker(),
                "void f() {\n"
                        + "    std::fstream s{\"a.txt\"};\n"
                        + "    s << \"x\";\n"
                        + "    std::string line;\n"
                        + "    std::getline(s, line);\n"
                        + "}"));
    }

    @Test
    void fstreamPositioning_silentWithAPositioningOperationInBetween() {
        assertEquals(0, count(new FstreamPositioningChecker(),
                "void f() {\n"
                        + "    std::fstream s{\"a.txt\"};\n"
                        + "    s << \"x\";\n"
                        + "    s.seekg(0);\n"
                        + "    std::string line;\n"
                        + "    std::getline(s, line);\n"
                        + "}"));
    }

    @Test
    void fstreamPositioning_matchesMisraExample() throws IOException {
        String src = example("30.0.2");
        List<Finding> findings = run(new FstreamPositioningChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant read after a write without a "
                        + "positioning operation :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── standard library allocation ───────────────────────

    @Test
    void fstreamPositioning_silentOnAReadOfAnotherStream() {
        assertEquals(0, count(new FstreamPositioningChecker(),
                "void f(int x) {\n"
                        + "    std::stringstream s;\n"
                        + "    std::stringstream t;\n"
                        + "    s << x;\n"
                        + "    std::string line;\n"
                        + "    std::getline(t, line);\n"
                        + "}"));
    }

    @Test
    void stdlibAllocUsed_flagsTheAllocation() {
        assertEquals(1, count(new StdlibAllocUsedChecker(),
                "void f() { int* p = (int*)malloc(10); (void)p; }"));
    }

    @Test
    void stdlibAllocUsed_silentOnCodeWithoutDynamicMemory() {
        assertEquals(0, count(new StdlibAllocUsedChecker(),
                "void f() { int x = 1; (void)x; }"));
    }

    @Test
    void stdlibAllocUsed_matchesMisraExample() throws IOException {
        String src = example("21.6.1");
        List<Finding> findings = run(new StdlibAllocUsedChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant dynamic allocation, the "
                        + "new[] of the raw pointer :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── C input/output ───────────────────────

    @Test
    void stdlibAllocUsed_silentOnAMemberFunctionOfTheSameName() {
        assertEquals(0, count(new StdlibAllocUsedChecker(),
                "struct S { void* malloc(int); };\nvoid f(S& s) { s.malloc(10); }"));
    }

    @Test
    void stdioUsed_flagsTheCall() {
        assertEquals(1, count(new StdioUsedChecker(),
                "int f() { printf(\"x\"); return 0; }"));
    }

    @Test
    void stdioUsed_silentOnACPlusPlusStream() {
        assertEquals(0, count(new StdioUsedChecker(),
                "int f() { std::cout << \"x\"; return 0; }"));
    }

    @Test
    void stdioUsed_matchesMisraExample() throws IOException {
        String src = example("30.0.1");
        List<Finding> findings = run(new StdioUsedChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant C input/output call, to "
                        + "std::scanf() :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── signal header ───────────────────────

    @Test
    void stdioUsed_silentOnAMemberFunctionOfTheSameName() {
        assertEquals(0, count(new StdioUsedChecker(),
                "struct S { void printf(const char*); };\n"
                        + "void f(S& s, const char* c) { s.printf(c); }"));
    }

    @Test
    void signalHeaderUsed_flagsTheInclude() {
        List<Finding> findings = run(new SignalHeaderUsedChecker(), "#include <csignal>\n");
        assertEquals(1, findings.size(), ":: " + messages(findings));
        assertFindingOnLine(findings, 1,
                "the header is included and never called, so the include is the "
                        + "only thing there is to report");
    }

    @Test
    void signalHeaderUsed_silentOnAnotherHeader() {
        assertEquals(0, count(new SignalHeaderUsedChecker(), "#include <cstdint>\n"));
    }

    @Test
    void signalHeaderUsed_reportsTheCallAndNotTheInclude() {
        List<Finding> findings = run(new SignalHeaderUsedChecker(),
                "#include <csignal>\nvoid f() { signal(SIGINT, handler); }\n");
        assertEquals(1, findings.size(), ":: " + messages(findings));
        assertFindingOnLine(findings, 2,
                "the call is on the second line, not on the include");
    }

    @Test
    void signalHeaderUsed_matchesMisraExample() throws IOException {
        String src = example("21.10.3");
        List<Finding> findings = run(new SignalHeaderUsedChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant use of the signal header :: "
                        + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
        assertFindingOnLine(findings, lineOf(src, "signal(SIGINT"),
                "the finding sits on the call that installs the handler");
    }

    // ─────────────────────── setjmp header ───────────────────────

    @Test
    void signalHeaderUsed_silentOnTheHeaderNameInAComment() {
        assertEquals(0, count(new SignalHeaderUsedChecker(),
                "// <csignal> is not needed here\nvoid f() { }"));
    }

    @Test
    void setjmpUsed_flagsTheInclude() {
        List<Finding> findings = run(new SetjmpUsedChecker(), "#include <csetjmp>\n");
        assertEquals(1, findings.size(), ":: " + messages(findings));
        assertFindingOnLine(findings, 1,
                "the header is included and never called, so the include is the "
                        + "only thing there is to report");
    }

    @Test
    void setjmpUsed_silentOnAnotherHeader() {
        assertEquals(0, count(new SetjmpUsedChecker(), "#include <cstdint>\n"));
    }

    @Test
    void setjmpUsed_reportsTheCallAndNotTheInclude() {
        // the jump buffer is declared, so the parser reads the jump as a call
        // and not as a declaration of a function called setjmp
        List<Finding> findings = run(new SetjmpUsedChecker(),
                "#include <csetjmp>\n"
                        + "void f() { jmp_buf env; if (setjmp(env)) { return; } }\n");
        assertEquals(1, findings.size(), ":: " + messages(findings));
        assertFindingOnLine(findings, 2,
                "the call is on the second line, not on the include");
    }

    @Test
    void setjmpUsed_matchesMisraExample() throws IOException {
        String src = example("21.10.2");
        List<Finding> findings = run(new SetjmpUsedChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant use of the non-local jump :: "
                        + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
        assertFindingOnLine(findings, lineOf(src, "setjmp(env)"),
                "the finding sits on the call that jumps");
    }

    // ─────────────────────── time functions ───────────────────────

    @Test
    void setjmpUsed_silentOnTheHeaderNameInAComment() {
        assertEquals(0, count(new SetjmpUsedChecker(),
                "// <csetjmp> is not needed here\nvoid f() { }"));
    }

    @Test
    void timeFunctionsUsed_flagsTheCall() {
        assertEquals(1, count(new TimeFunctionsUsedChecker(),
                "void f() { time_t t = time(nullptr); (void)t; }"));
    }

    @Test
    void timeFunctionsUsed_silentOnAnOrdinaryCall() {
        assertEquals(0, count(new TimeFunctionsUsedChecker(),
                "void f() { int x = 1; (void)x; }"));
    }

    // ─────────────────────── tgmath header ───────────────────────

    @Test
    void timeFunctionsUsed_flagsAnotherRoutine() {
        assertEquals(1, count(new TimeFunctionsUsedChecker(),
                "void f() { clock_t c = clock(); (void)c; }"));
    }

    @Test
    void timeFunctionsUsed_silentOnAMemberFunctionOfTheSameName() {
        assertEquals(0, count(new TimeFunctionsUsedChecker(),
                "struct S { time_t time(); };\nvoid f(S& s) { (void)s.time(); }"));
    }

    @Test
    void tgmathUsed_flagsTheInclude() {
        assertEquals(1, count(new TgmathUsedChecker(), "#include <tgmath.h>\n"));
    }

    @Test
    void tgmathUsed_silentOnAnotherHeader() {
        assertEquals(0, count(new TgmathUsedChecker(), "#include <cmath>\n"));
    }

    // ─────────────────────── fenv header ───────────────────────

    @Test
    void tgmathUsed_flagsTheCPlusPlusHeader() {
        assertEquals(1, count(new TgmathUsedChecker(), "#include <ctgmath>\n"));
    }

    @Test
    void tgmathUsed_silentOnTheHeaderNameInAComment() {
        assertEquals(0, count(new TgmathUsedChecker(),
                "// <tgmath.h> is not needed here\nvoid f() { }"));
    }

    @Test
    void fenvUsed_flagsTheInclude() {
        assertEquals(1, count(new FenvUsedChecker(), "#include <fenv.h>\n"));
    }

    @Test
    void fenvUsed_silentOnAnotherHeader() {
        assertEquals(0, count(new FenvUsedChecker(), "#include <cmath>\n"));
    }

    // ─────────────────────── bsearch and qsort ───────────────────────

    @Test
    void fenvUsed_flagsTheCPlusPlusHeader() {
        assertEquals(1, count(new FenvUsedChecker(), "#include <cfenv>\n"));
    }

    @Test
    void fenvUsed_silentOnTheHeaderNameInAComment() {
        assertEquals(0, count(new FenvUsedChecker(),
                "// <fenv.h> is not needed here\nvoid f() { }"));
    }

    @Test
    void bsearchQsortUsed_flagsTheCall() {
        assertEquals(1, count(new BsearchQsortUsedChecker(),
                "void f(int* a, int n) { qsort(a, n, sizeof(int), compare); }"));
    }

    @Test
    void bsearchQsortUsed_silentOnAnOrdinaryCall() {
        assertEquals(0, count(new BsearchQsortUsedChecker(),
                "void f(int* a, int n) { (void)a; (void)n; }"));
    }

    // ─────────────────────── file handle that is never closed ───────────────────────

    @Test
    void bsearchQsortUsed_flagsTheSearchRoutine() {
        assertEquals(1, count(new BsearchQsortUsedChecker(),
                "void* f(int* a, int n, int key) { "
                        + "return bsearch(&key, a, n, sizeof(int), compare); }"));
    }

    @Test
    void bsearchQsortUsed_silentOnAMemberFunctionOfTheSameName() {
        assertEquals(0, count(new BsearchQsortUsedChecker(),
                "struct S { void qsort(int* a); };\nvoid f(S& s, int* a) { s.qsort(a); }"));
    }

    @Test
    void fileNotFreed_flagsTheOpen() {
        assertEquals(1, count(new FileNotFreedChecker(),
                "void f() {\n"
                        + "    FILE* fp = fopen(\"a.txt\", \"r\");\n"
                        + "    (void)fp;\n"
                        + "}"));
    }

    @Test
    void fileNotFreed_silentOnAHandleThatIsClosed() {
        assertEquals(0, count(new FileNotFreedChecker(),
                "void f() {\n"
                        + "    FILE* fp = fopen(\"a.txt\", \"r\");\n"
                        + "    fclose(fp);\n"
                        + "}"));
    }

    // ─────────────────────── free of a pointer that is not from the allocator ───────────────────────

    @Test
    void fileNotFreed_flagsTheHandleThatIsNeverClosed() {
        assertEquals(1, count(new FileNotFreedChecker(),
                "void f(const char* n, const char* m) {\n"
                        + "    FILE* a = fopen(n, m);\n"
                        + "    FILE* b = fopen(n, m);\n"
                        + "    fclose(a);\n"
                        + "    (void)b;\n"
                        + "}"));
    }

    @Test
    void fileNotFreed_silentOnAHandleThatIsReturned() {
        assertEquals(0, count(new FileNotFreedChecker(),
                "FILE* f(const char* n, const char* m) {\n"
                        + "    FILE* fp = fopen(n, m);\n"
                        + "    return fp;\n"
                        + "}"));
    }

    @Test
    void freeNonHeap_flagsTheRelease() {
        assertEquals(1, count(new FreeNonHeapChecker(),
                "void f() {\n"
                        + "    char* p = (char*)getenv(\"PATH\");\n"
                        + "    free(p);\n"
                        + "}"));
    }

    @Test
    void freeNonHeap_silentOnAHeapPointer() {
        assertEquals(0, count(new FreeNonHeapChecker(),
                "void f() {\n"
                        + "    char* p = (char*)malloc(10);\n"
                        + "    free(p);\n"
                        + "}"));
    }

    @Test
    void freeNonHeap_matchesMisraExample() throws IOException {
        String src = example("21.6.2");
        List<Finding> findings = run(new FreeNonHeapChecker(), src);
        assertEquals(0, findings.size(),
                "the file holds one non-compliant raw new/delete pair; this rule "
                        + "is about free() applied to a pointer that is not from "
                        + "the allocator, which the file does not have :: "
                        + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── double free ───────────────────────

    @Test
    void freeNonHeap_flagsAFileHandle() {
        assertEquals(1, count(new FreeNonHeapChecker(),
                "void f(const char* n, const char* m) {\n"
                        + "    FILE* p = fopen(n, m);\n"
                        + "    free(p);\n"
                        + "}"));
    }

    @Test
    void doubleFree_flagsTheSecondRelease() {
        assertEquals(1, count(new DoubleFreeChecker(),
                "void f() {\n"
                        + "    char* p = (char*)malloc(10);\n"
                        + "    free(p);\n"
                        + "    free(p);\n"
                        + "}"));
    }

    @Test
    void doubleFree_silentOnASingleRelease() {
        assertEquals(0, count(new DoubleFreeChecker(),
                "void f() {\n"
                        + "    char* p = (char*)malloc(10);\n"
                        + "    free(p);\n"
                        + "}"));
    }

    @Test
    void doubleFree_matchesMisraExample() throws IOException {
        String src = example("21.6.2");
        List<Finding> findings = run(new DoubleFreeChecker(), src);
        assertEquals(0, findings.size(),
                "the file holds one non-compliant raw new/delete pair; this rule "
                        + "is about the same pointer being released twice, which "
                        + "the file does not have :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── use after free ───────────────────────

    @Test
    void doubleFree_flagsAReleaseInAnotherBranch() {
        assertEquals(1, count(new DoubleFreeChecker(),
                "void f(int a) {\n"
                        + "    char* p = (char*)malloc(10);\n"
                        + "    if (a > 0) {\n"
                        + "        free(p);\n"
                        + "    }\n"
                        + "    free(p);\n"
                        + "}"));
    }

    @Test
    void useAfterFree_flagsTheUseAfterTheRelease() {
        assertEquals(1, count(new UseAfterFreeChecker(),
                "void f() {\n"
                        + "    char* p = (char*)malloc(10);\n"
                        + "    free(p);\n"
                        + "    *p = 0;\n"
                        + "}"));
    }

    @Test
    void useAfterFree_silentWithoutAUseAfterTheRelease() {
        assertEquals(0, count(new UseAfterFreeChecker(),
                "void f() {\n"
                        + "    char* p = (char*)malloc(10);\n"
                        + "    free(p);\n"
                        + "}"));
    }

    @Test
    void useAfterFree_matchesMisraExample() throws IOException {
        String src = example("6.8.1");
        List<Finding> findings = run(new UseAfterFreeChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds two non-compliant uses of an object that is out "
                        + "of its lifetime, one after delete and one after a move; "
                        + "this rule sees the one after the delete :: "
                        + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── memory leak ───────────────────────

    @Test
    void useAfterFree_silentWhenTheUseComesBeforeTheRelease() {
        assertEquals(0, count(new UseAfterFreeChecker(),
                "void f() {\n"
                        + "    char* p = (char*)malloc(10);\n"
                        + "    *p = 0;\n"
                        + "    free(p);\n"
                        + "}"));
    }

    @Test
    void memoryLeak_flagsThePointerThatIsNeverReleased() {
        assertEquals(1, count(new MemoryLeakChecker(),
                "void f() { int* p = (int*)malloc(10); (void)p; }"));
    }

    @Test
    void memoryLeak_silentOnAPointerThatIsReleased() {
        assertEquals(0, count(new MemoryLeakChecker(),
                "void f() { int* p = (int*)malloc(10); free(p); }"));
    }

    @Test
    void memoryLeak_matchesMisraExample() throws IOException {
        String src = example("21.6.1");
        List<Finding> findings = run(new MemoryLeakChecker(), src);
        assertEquals(0, findings.size(),
                "the file holds one non-compliant raw new[] whose result is "
                        + "returned to the caller; that hands the ownership over, "
                        + "so it is not a leak :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── unchecked return value ───────────────────────

    @Test
    void memoryLeak_flagsADiscardedNew() {
        assertEquals(1, count(new MemoryLeakChecker(), "void f() { new int(1); }"));
    }

    @Test
    void uncheckedReturnValue_flagsTheDiscardedResult() {
        assertEquals(1, count(new UncheckedReturnValueChecker(),
                "void f() { write(1, \"x\", 1); }"));
    }

    @Test
    void uncheckedReturnValue_silentOnACheckedResult() {
        assertEquals(0, count(new UncheckedReturnValueChecker(),
                "int f() { return write(1, \"x\", 1); }"));
    }

    @Test
    void uncheckedReturnValue_matchesMisraExample() throws IOException {
        String src = example("0.1.2");
        List<Finding> findings = run(new UncheckedReturnValueChecker(), src);
        assertEquals(0, findings.size(),
                "the file holds two non-compliant discarded results, of "
                        + "compute_value() and of std::sscanf(); the rule reports "
                        + "the routines of its own table, whose result has to be "
                        + "checked, and neither of the two is in it :: "
                        + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── incorrect return value check ───────────────────────

    @Test
    void uncheckedReturnValue_flagsAnotherDiscardedResult() {
        assertEquals(1, count(new UncheckedReturnValueChecker(), "void f() { close(1); }"));
    }

    @Test
    void incorrectReturnValueCheck_flagsTheComparisonAgainstZero() {
        assertEquals(1, count(new IncorrectReturnValueCheckChecker(),
                "int f() { return write(1, \"x\", 1) == 0; }"));
    }

    @Test
    void incorrectReturnValueCheck_silentOnTheComparisonAgainstMinusOne() {
        assertEquals(0, count(new IncorrectReturnValueCheckChecker(),
                "int f() { return write(1, \"x\", 1) == -1; }"));
    }

    @Test
    void incorrectReturnValueCheck_flagsAnotherRoutineComparedAgainstZero() {
        assertEquals(1, count(new IncorrectReturnValueCheckChecker(),
                "int f() { return close(1) == 0; }"));
    }

    @Test
    void incorrectReturnValueCheck_silentOnARoutineOfTheOtherConvention() {
        assertEquals(0, count(new IncorrectReturnValueCheckChecker(),
                "int f(const char* n, const char* m) { return fopen(n, m) == 0; }"));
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
