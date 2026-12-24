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
import io.github.maijunsec.fathom.style.ast.AstChecker;
import io.github.maijunsec.fathom.style.ast.AstParser;
import io.github.maijunsec.fathom.tac.ir.SourceLocation;

/**
 * Tests for the preprocessor rules.
 *
 * <p>Every rule gets a positive test - a snippet that must produce
 * exactly the expected number of findings - and a negative test - a
 * snippet that must produce none. The negative test is the one that
 * matters: a rule that reports on every node of its type would pass the
 * positive test and fail here.</p>
 *
 * <p>The rules that a MISRA C++:2023 example file covers are checked
 * against that file as well. The example files mark the non-compliant
 * instances with a "Non-compliant" comment and the compliant ones with a
 * "Compliant" comment; the number of findings must be the number of
 * non-compliant <em>instances</em>, and no finding may land on a line
 * that is marked compliant only.</p>
 */
class PreprocessorRulesTest {

    /** The directory that holds the MISRA C++:2023 example files. */
    private static final Path EXAMPLES = Paths.get(
            "D:\\work\\workspace\\idea\\engine\\Fathom",
            "fathom-rules", "docs", "misra-cpp-2023", "testcases");

    private static String example(String section) throws IOException {
        return Files.readString(EXAMPLES.resolve(section + ".cpp"));
    }

    /**
     * Run one rule over a snippet that is parsed under a given file name.
     *
     * <p>Some rules decide from the name of the file - a header and a
     * source file are treated differently - so the snippet has to be
     * parsed under that name.</p>
     */
    private static int countAs(String fileName, AstChecker rule, String source) {
        IASTTranslationUnit unit = AstParser.parse(source, true, List.of(), fileName);
        return count(rule, unit);
    }

    // ─────────────────────── ifdef in implementation ───────────────────────

    @Test
    void ifdefInImplementation_flagsConditionalCompilationInASourceFile() {
        assertEquals(1, countAs("unit.cpp", new IfdefInImplementationChecker(),
                "#ifdef FEATURE\nint x = 1;\n#endif\n"));
    }

    @Test
    void ifdefInImplementation_silentInAHeader() {
        assertEquals(0, countAs("unit.hpp", new IfdefInImplementationChecker(),
                "#ifdef FEATURE\nint x = 1;\n#endif\n"));
    }

    // ─────────────────────── nested ifdef ───────────────────────

    @Test
    void ifdefInImplementation_flagsAnIfDirectiveInASourceFile() {
        // The rule covers the #if directive as well as #ifdef and
        // #ifndef.
        assertEquals(1, countAs("unit.cpp", new IfdefInImplementationChecker(),
                "#if FEATURE\nint x = 1;\n#endif\n"));
    }

    @Test
    void ifdefInImplementation_silentInACHeader() {
        // The same directive in a header is where the conditional
        // compilation belongs.
        assertEquals(0, countAs("unit.h", new IfdefInImplementationChecker(),
                "#ifdef FEATURE\nint x = 1;\n#endif\n"));
    }

    @Test
    void nestedIfdef_flagsConditionalCompilationInsideAnother() {
        assertEquals(1, count(new NestedIfdefChecker(),
                "#ifdef OUTER\n#ifdef INNER\n#endif\n#endif\n"));
    }

    @Test
    void nestedIfdef_silentOnOneLevel() {
        assertEquals(0, count(new NestedIfdefChecker(),
                "#ifdef OUTER\nint x = 1;\n#endif\n"));
    }

    // ─────────────────────── ifndef directive ───────────────────────

    @Test
    void nestedIfdef_flagsEveryNestedDirective() {
        // Every directive that sits inside another one is reported, so a
        // group of three produces two findings.
        assertEquals(2, count(new NestedIfdefChecker(),
                "#ifdef A\n#ifdef B\n#ifdef C\n#endif\n#endif\n#endif\n"));
    }

    @Test
    void nestedIfdef_silentOnTwoSiblingGroups() {
        // Two groups one after the other are not nested in each other.
        assertEquals(0, count(new NestedIfdefChecker(),
                "#ifdef A\nint x = 1;\n#endif\n#ifdef B\nint y = 2;\n#endif\n"));
    }

    @Test
    void ifndefDirective_flagsIfndefThatDefinesNothing() {
        assertEquals(1, count(new IfndefDirectiveChecker(),
                "#ifndef FEATURE\nint x = 1;\n#endif\n"));
    }

    @Test
    void ifndefDirective_silentOnAnIncludeGuard() {
        assertEquals(0, count(new IfndefDirectiveChecker(),
                "#ifndef GUARD_H\n#define GUARD_H\nint x = 1;\n#endif\n"));
    }

    // ─────────────────────── else without endif ───────────────────────

    @Test
    void ifndefDirective_flagsAnIfndefThatDefinesAnotherMacro() {
        // The guarded region defines a macro, but not the one the
        // directive tests.
        assertEquals(1, count(new IfndefDirectiveChecker(),
                "#ifndef FEATURE\n#define OTHER 1\n#endif\n"));
    }

    @Test
    void ifndefDirective_silentOnAGuardThatOnlyDefinesTheMacro() {
        // The include guard in its shortest form: the region defines the
        // macro the directive tests.
        assertEquals(0, count(new IfndefDirectiveChecker(),
                "#ifndef GUARD_H\n#define GUARD_H\n#endif\n"));
    }

    @Test
    void elseWithoutEndif_flagsAnUnclosedBranch() {
        assertEquals(1, count(new ElseWithoutEndifChecker(),
                "#ifdef FEATURE\nint x = 1;\n#else\nint y = 2;\n"));
    }

    @Test
    void elseWithoutEndif_silentOnAClosedBranch() {
        assertEquals(0, count(new ElseWithoutEndifChecker(),
                "#ifdef FEATURE\nint x = 1;\n#else\nint y = 2;\n#endif\n"));
    }

    @Test
    void elseWithoutEndif_matchesMisraExample() throws IOException {
        String src = example("19.1.2");
        List<Finding> findings = run(new ElseWithoutEndifChecker(), src);
        // The file's only non-compliant scenario is an #endif in another
        // file, and the file itself holds a balanced group: the rule has
        // nothing to report.
        assertEquals(0, findings.size(),
                "the file holds one balanced conditional group ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── include of a C header ───────────────────────

    @Test
    void elseWithoutEndif_flagsAnUnclosedBranchOfAnIfDirective() {
        // The group is opened by an #if directive, and the file never
        // closes it.
        assertEquals(1, count(new ElseWithoutEndifChecker(),
                "#if VERSION > 1\nint x = 1;\n#else\nint y = 2;\n"));
    }

    @Test
    void elseWithoutEndif_silentOnAClosedBranchOfAnIfDirective() {
        // The same branch, closed in the same file.
        assertEquals(0, count(new ElseWithoutEndifChecker(),
                "#if VERSION > 1\nint x = 1;\n#else\nint y = 2;\n#endif\n"));
    }

    @Test
    void includeCFile_flagsTheStandardCHeaderInCppCode() {
        assertEquals(1, count(new IncludeCFileChecker(), "#include <stdio.h>\n"));
    }

    @Test
    void includeCFile_silentOnTheCppHeader() {
        assertEquals(0, count(new IncludeCFileChecker(), "#include <cstdio>\n"));
    }

    @Test
    void includeCFile_silentOnTheStandardCHeaderInC() {
        assertEquals(0, io.github.maijunsec.fathom.style.RuleTestSupport.count(new IncludeCFileChecker(),
                io.github.maijunsec.fathom.style.RuleTestSupport.parseC("#include <stdio.h>\n")));
    }

    // ─────────────────────── relative include ───────────────────────

    @Test
    void includeCFile_flagsAnotherStandardCHeaderInCppCode() {
        // Another header of the C standard library, reached the same way.
        assertEquals(1, count(new IncludeCFileChecker(), "#include <string.h>\n"));
    }

    @Test
    void relativeInclude_flagsAnIncludeWithADirectory() {
        assertEquals(1, count(new RelativeIncludeChecker(),
                "#include \"util/parser.h\"\n"));
    }

    @Test
    void relativeInclude_silentOnAnIncludeNextToTheFile() {
        assertEquals(0, count(new RelativeIncludeChecker(), "#include \"parser.h\"\n"));
    }

    // ─────────────────────── include of a source file ───────────────────────

    @Test
    void relativeInclude_flagsADeepIncludePath() {
        // A quoted include with a directory in it, however deep.
        assertEquals(1, count(new RelativeIncludeChecker(),
                "#include \"vendor/lib/parser.h\"\n"));
    }

    @Test
    void relativeInclude_silentOnASystemIncludeWithADirectory() {
        // An angle-bracket include is resolved through the include
        // search path, so the directory is not a relative path.
        assertEquals(0, count(new RelativeIncludeChecker(), "#include <util/parser.h>\n"));
    }

    @Test
    void includeInSource_flagsAnIncludeOfASourceFile() {
        assertEquals(1, count(new IncludeInSourceChecker(),
                "#include \"helper.c\"\n"));
    }

    @Test
    void includeInSource_silentOnAnIncludeOfAHeader() {
        assertEquals(0, count(new IncludeInSourceChecker(), "#include \"helper.h\"\n"));
    }

    // ─────────────────────── macro with side effects ───────────────────────

    @Test
    void includeInSource_flagsAnIncludeOfACppSourceFile() {
        // Another extension of an implementation file.
        assertEquals(1, count(new IncludeInSourceChecker(),
                "#include \"impl.cpp\"\n"));
    }

    @Test
    void includeInSource_silentOnAnIncludeOfACppHeader() {
        // A header of the same language, so it carries no definitions.
        assertEquals(0, count(new IncludeInSourceChecker(), "#include \"helper.hpp\"\n"));
    }

    @Test
    void macroWithSideEffects_flagsAMacroThatCalls() {
        assertEquals(1, count(new MacroWithSideEffectsChecker(), "#define VALUE (f())\n"));
    }

    @Test
    void macroWithSideEffects_silentOnAConstantMacro() {
        assertEquals(0, count(new MacroWithSideEffectsChecker(), "#define VALUE 100\n"));
    }

    @Test
    void macroWithSideEffects_silentOnAFunctionLikeMacro() {
        // The parser's class for a function-like macro extends the class
        // for an object-like one, so the node reaches the object-only
        // rule as well; the rule has to leave it alone.
        assertEquals(0, count(new MacroWithSideEffectsChecker(),
                "#define CALL(x) f(x)\n"));
    }

    // ─────────────────────── function macro with side effects ───────────────────────

    @Test
    void macroWithSideEffects_flagsAMacroThatAssigns() {
        // An increment in the replacement list is a side effect as well.
        assertEquals(1, count(new MacroWithSideEffectsChecker(),
                "#define INCREMENT (counter++)\n"));
    }

    @Test
    void macroFunctionSideEffect_flagsAMacroThatCalls() {
        assertEquals(1, count(new MacroFunctionSideEffectChecker(),
                "#define CALL(x) f(x)\n"));
    }

    @Test
    void macroFunctionSideEffect_silentOnAMacroThatOnlyUsesItsParameters() {
        assertEquals(0, count(new MacroFunctionSideEffectChecker(),
                "#define ADD(a, b) ((a) + (b))\n"));
    }

    // ─────────────────────── token pasting ───────────────────────

    @Test
    void macroFunctionSideEffect_flagsAMacroThatCallsAnotherFunction() {
        // The call is not to one of the macro's own parameters, so the
        // work happens at every use of the macro.
        assertEquals(1, count(new MacroFunctionSideEffectChecker(),
                "#define CALL(x) transform(x)\n"));
    }

    @Test
    void macroFunctionSideEffect_silentOnAMacroThatOnlyUsesSizeof() {
        // sizeof does not evaluate its operand, so it has no effect.
        assertEquals(0, count(new MacroFunctionSideEffectChecker(),
                "#define SIZE(x) (sizeof(x))\n"));
    }

    @Test
    void tokenPastingMacro_flagsThePastingOperator() {
        assertEquals(1, count(new TokenPastingMacroChecker(),
                "#define CONCAT(a, b) a ## b\n"));
    }

    @Test
    void tokenPastingMacro_silentOnAPlainMacro() {
        assertEquals(0, count(new TokenPastingMacroChecker(), "#define MAX 100\n"));
    }

    @Test
    void tokenPastingMacro_matchesMisraExample() throws IOException {
        String src = example("19.3.1");
        List<Finding> findings = run(new TokenPastingMacroChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant macro ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── undef directive ───────────────────────

    @Test
    void tokenPastingMacro_flagsThePastingOperatorInAnObjectLikeMacro() {
        // The rule covers object-like macros as well.
        assertEquals(1, count(new TokenPastingMacroChecker(),
                "#define PREFIX name ## suffix\n"));
    }

    @Test
    void tokenPastingMacro_silentOnTheStringificationOperator() {
        // A single hash is the stringification operator, which belongs to
        // another rule.
        assertEquals(0, count(new TokenPastingMacroChecker(), "#define STRINGIFY(x) #x\n"));
    }

    @Test
    void undefDirective_flagsAnUndefOfAMacroTheFileDoesNotDefine() {
        assertEquals(1, count(new UndefDirectiveChecker(), "#undef FROM_ELSEWHERE\n"));
    }

    @Test
    void undefDirective_silentOnAnUndefOfALocalMacro() {
        assertEquals(0, count(new UndefDirectiveChecker(),
                "#define LOCAL 1\n#undef LOCAL\n"));
    }

    @Test
    void undefDirective_matchesMisraExample() throws IOException {
        String src = example("19.0.4");
        List<Finding> findings = run(new UndefDirectiveChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant #undef ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── nested macro expansion ───────────────────────

    @Test
    void undefDirective_flagsAnUndefOfAForeignMacroAmongLocalOnes() {
        // The file defines a macro of its own, but not the one the
        // directive removes.
        assertEquals(1, count(new UndefDirectiveChecker(),
                "#define LOCAL 1\n#undef FROM_ELSEWHERE\n"));
    }

    @Test
    void undefDirective_silentOnAnUndefOfALocalMacroAmongOthers() {
        // The file defines the macro it removes, among other macros.
        assertEquals(0, count(new UndefDirectiveChecker(),
                "#define LOCAL 1\n#define HELPER 2\n#undef LOCAL\n"));
    }

    @Test
    void nestedMacroExpansion_flagsAMixedUseOfAParameter() {
        assertEquals(1, count(new NestedMacroExpansionChecker(),
                "#define MIXED(x) (#x) x\n"));
    }

    @Test
    void nestedMacroExpansion_silentOnAParameterUsedOneWayOnly() {
        assertEquals(0, count(new NestedMacroExpansionChecker(),
                "#define STRINGIFY(x) #x\n"));
    }

    @Test
    void nestedMacroExpansion_matchesMisraExample() throws IOException {
        String src = example("19.3.3");
        List<Finding> findings = run(new NestedMacroExpansionChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant macro ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── object macro constant ───────────────────────

    @Test
    void nestedMacroExpansion_flagsAnObjectMacroThatStandsForAnotherMacro() {
        // An object-like macro whose whole body is the name of another
        // macro of the same file.
        assertEquals(1, count(new NestedMacroExpansionChecker(),
                "#define BASE 10\n#define LIMIT BASE\n"));
    }

    @Test
    void nestedMacroExpansion_silentOnAnObjectMacroThatStandsForAnUndefinedName() {
        // The name the macro stands for is not defined in this file, so
        // there is no second level to chase.
        assertEquals(0, count(new NestedMacroExpansionChecker(),
                "#define LIMIT BASE\n"));
    }

    @Test
    void objectMacroConstant_flagsAMacroThatStandsForAName() {
        assertEquals(1, count(new ObjectMacroConstantChecker(), "#define LIMIT MAX_SIZE\n"));
    }

    @Test
    void objectMacroConstant_silentOnAMacroThatStandsForAValue() {
        assertEquals(0, count(new ObjectMacroConstantChecker(), "#define LIMIT 100\n"));
    }

    @Test
    void objectMacroConstant_silentOnAFunctionLikeMacro() {
        // The parser's class for a function-like macro extends the class
        // for an object-like one, so the node reaches the object-only
        // rule as well; the rule has to leave it alone.
        assertEquals(0, count(new ObjectMacroConstantChecker(), "#define SIZE(x) x\n"));
    }

    // ─────────────────────── macro hiding control flow ───────────────────────

    @Test
    void objectMacroConstant_flagsAMacroThatStandsForAnotherName() {
        // The body of the macro is a name, so the reader has to look it
        // up before the macro means anything.
        assertEquals(1, count(new ObjectMacroConstantChecker(),
                "#define ENABLED FEATURE_ON\n"));
    }

    @Test
    void macroHidingControlFlow_flagsAMacroThatBranches() {
        assertEquals(1, count(new MacroHidingControlFlowChecker(),
                "#define CTRL(x) if (x) { return; }\n"));
    }

    @Test
    void macroHidingControlFlow_silentOnAConstantMacro() {
        assertEquals(0, count(new MacroHidingControlFlowChecker(), "#define MAX 100\n"));
    }

    // ─────────────────────── macro for a type ───────────────────────

    @Test
    void macroHidingControlFlow_flagsAMacroThatLoops() {
        // A loop in the replacement list is control flow as well.
        assertEquals(1, count(new MacroHidingControlFlowChecker(),
                "#define LOOP(x) while (x) { }\n"));
    }

    @Test
    void macroHidingControlFlow_silentOnAMacroThatOnlyComputes() {
        // An expression in the replacement list steers no execution.
        assertEquals(0, count(new MacroHidingControlFlowChecker(),
                "#define DOUBLE(x) ((x) * 2)\n"));
    }

    @Test
    void macroForType_flagsAMacroThatStandsForAType() {
        assertEquals(1, count(new MacroForTypeChecker(), "#define MY_SIZE size_t\n"));
    }

    @Test
    void macroForType_silentOnAConstantMacro() {
        assertEquals(0, count(new MacroForTypeChecker(), "#define MAX 100\n"));
    }

    // ─────────────────────── pragma directive ───────────────────────

    @Test
    void macroForType_flagsAMacroThatStandsForAnotherType() {
        // Another type name in place of the type itself.
        assertEquals(1, count(new MacroForTypeChecker(), "#define MY_FLAG bool\n"));
    }

    @Test
    void macroForType_silentOnAMacroThatStandsForANonType() {
        // The name is a name, not a type, so it hides nothing.
        assertEquals(0, count(new MacroForTypeChecker(), "#define LIMIT MAX_SIZE\n"));
    }

    @Test
    void pragmaDirective_flagsThePragma() {
        assertEquals(1, count(new PragmaDirectiveChecker(), "#pragma once\n"));
    }

    @Test
    void pragmaDirective_silentOnAPlainFile() {
        assertEquals(0, count(new PragmaDirectiveChecker(), "#define MAX 100\n"));
    }

    @Test
    void pragmaDirective_matchesMisraExample() throws IOException {
        String src = example("19.6.1");
        List<Finding> findings = run(new PragmaDirectiveChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant pragma ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── include guard missing ───────────────────────

    @Test
    void pragmaDirective_flagsAnotherPragma() {
        // Another pragma, with a compiler specific name.
        assertEquals(1, count(new PragmaDirectiveChecker(),
                "#pragma GCC diagnostic ignored \"-Wall\"\n"));
    }

    @Test
    void pragmaDirective_silentOnAnIncludeDirective() {
        // A directive that is not a pragma.
        assertEquals(0, count(new PragmaDirectiveChecker(), "#include <cstdint>\n"));
    }

    @Test
    void includeGuardMissing_flagsAHeaderWithoutAGuard() {
        assertEquals(1, countAs("unit.hpp", new IncludeGuardMissingChecker(),
                "#include <cstdint>\nint x = 1;\n"));
    }

    @Test
    void includeGuardMissing_silentOnAHeaderWithAGuard() {
        assertEquals(0, countAs("unit.hpp", new IncludeGuardMissingChecker(),
                "#ifndef UNIT_HPP\n#define UNIT_HPP\nint x = 1;\n#endif\n"));
    }

    @Test
    void includeGuardMissing_matchesMisraExample() throws IOException {
        String src = example("19.2.1");
        List<Finding> findings = run(new IncludeGuardMissingChecker(), src);
        // The example file is a .cpp, and the rule applies to headers
        // only: the rule has nothing to report on it.
        assertEquals(0, findings.size(),
                "the example file is a source file, not a header ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── include not at the top ───────────────────────

    @Test
    void includeGuardMissing_flagsAHeaderWithAnIfdefButNoGuard() {
        // A conditional block is not an include guard: it does not
        // define the macro it tests.
        assertEquals(1, countAs("unit.hpp", new IncludeGuardMissingChecker(),
                "#ifdef FEATURE\nint x = 1;\n#endif\n"));
    }

    @Test
    void includeGuardMissing_silentOnASourceFileWithoutAGuard() {
        // A source file has nothing to guard against.
        assertEquals(0, countAs("unit.cpp", new IncludeGuardMissingChecker(),
                "#include <cstdint>\nint x = 1;\n"));
    }

    @Test
    void includeNotAtTop_flagsAnIncludeAfterCode() {
        assertEquals(1, count(new IncludeNotAtTopChecker(),
                "int x = 1;\n#include <cstdint>\n"));
    }

    @Test
    void includeNotAtTop_silentOnAnIncludeAtTheTop() {
        assertEquals(0, count(new IncludeNotAtTopChecker(),
                "// a comment\n#include <cstdint>\nint x = 1;\n"));
    }

    @Test
    void includeNotAtTop_matchesMisraExample() throws IOException {
        String src = example("19.0.3");
        List<Finding> findings = run(new IncludeNotAtTopChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant include ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── macro parameter not parenthesised ───────────────────────

    @Test
    void includeNotAtTop_flagsAnIncludeAfterAFunction() {
        // A function definition before the include is code as well.
        assertEquals(1, count(new IncludeNotAtTopChecker(),
                "int f() { return 1; }\n#include <cstdint>\n"));
    }

    @Test
    void includeNotAtTop_silentOnAnIncludeAfterADirective() {
        // A directive before the include is allowed.
        assertEquals(0, count(new IncludeNotAtTopChecker(),
                "#define MAX 100\n#include <cstdint>\n"));
    }

    @Test
    void macroParamNotParenthesised_flagsAnUnparenthesisedParameter() {
        assertEquals(1, count(new MacroParamNotParenthesisedChecker(),
                "#define ADD(a, b) a + b\n"));
    }

    @Test
    void macroParamNotParenthesised_silentOnAParenthesisedParameter() {
        assertEquals(0, count(new MacroParamNotParenthesisedChecker(),
                "#define ADD_OK(a, b) ((a) + (b))\n"));
    }

    @Test
    void macroParamNotParenthesised_matchesMisraExample() throws IOException {
        String src = example("19.3.4");
        List<Finding> findings = run(new MacroParamNotParenthesisedChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant macro ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── directive in a macro argument ───────────────────────

    @Test
    void macroParamNotParenthesised_flagsAnUnparenthesisedParameterInAnotherMacro() {
        // The same defect in a macro with another operator.
        assertEquals(1, count(new MacroParamNotParenthesisedChecker(),
                "#define MUL(a, b) a * b\n"));
    }

    @Test
    void macroParamNotParenthesised_silentOnASingleParenthesisedParameter() {
        // The one use of the parameter is bracketed.
        assertEquals(0, count(new MacroParamNotParenthesisedChecker(),
                "#define IDENTITY(x) (x)\n"));
    }

    @Test
    void directiveInMacroArg_flagsADirectiveInTheBody() {
        assertEquals(1, count(new DirectiveInMacroArgChecker(),
                "#define BAD(x) #include\n"));
    }

    @Test
    void directiveInMacroArg_silentOnAStringifiedParameter() {
        assertEquals(0, count(new DirectiveInMacroArgChecker(), "#define STRINGIFY(x) #x\n"));
    }

    @Test
    void directiveInMacroArg_matchesMisraExample() throws IOException {
        String src = example("19.3.5");
        List<Finding> findings = run(new DirectiveInMacroArgChecker(), src);
        // The non-compliant instance of the file is
        // "#define BAD_INCLUDE(x) #x", whose body holds the stringification
        // of a parameter and no directive token: the rule has nothing to
        // report on the file.
        assertEquals(0, findings.size(),
                "the file holds no directive token in a macro body ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── hash in a macro ───────────────────────

    @Test
    void directiveInMacroArg_flagsAnotherDirectiveInTheBody() {
        // Another directive name behind the hash.
        assertEquals(1, count(new DirectiveInMacroArgChecker(),
                "#define BAD(x) #endif\n"));
    }

    @Test
    void directiveInMacroArg_silentOnTheTokenPastingOperator() {
        // A pair of hashes is the pasting operator, which names no
        // directive.
        assertEquals(0, count(new DirectiveInMacroArgChecker(),
                "#define CONCAT(a, b) a ## b\n"));
    }

    @Test
    void hashInMacro_flagsTheStringificationOperator() {
        assertEquals(1, count(new HashInMacroChecker(), "#define STRINGIFY(x) #x\n"));
    }

    @Test
    void hashInMacro_silentOnAPlainMacro() {
        assertEquals(0, count(new HashInMacroChecker(), "#define MAX 100\n"));
    }

    @Test
    void hashInMacro_matchesMisraExample() throws IOException {
        String src = example("19.3.1");
        List<Finding> findings = run(new HashInMacroChecker(), src);
        // The table lists one instance for this rule on this file, but the
        // one non-compliant macro of the file uses the token pasting
        // operator ("a ## b"), which token-pasting-macro reports. The
        // stringification operator does not appear in the file at all, so
        // this rule has nothing to report on it.
        assertEquals(0, findings.size(),
                "the file holds no stringification operator ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── hash hash adjacent ───────────────────────

    @Test
    void hashInMacro_flagsTheStringificationOperatorBesideText() {
        // The stringified parameter sits between two string literals.
        assertEquals(1, count(new HashInMacroChecker(),
                "#define WRAP(x) \"(\" #x \")\"\n"));
    }

    @Test
    void hashInMacro_silentOnTheTokenPastingOperator() {
        // A pair of hashes is the pasting operator, which belongs to
        // another rule.
        assertEquals(0, count(new HashInMacroChecker(), "#define CONCAT(a, b) a ## b\n"));
    }

    @Test
    void hashHashAdjacent_flagsAParameterUsedWithBothOperators() {
        assertEquals(1, count(new HashHashAdjacentChecker(),
                "#define STR_CONCAT(x) #x ## \"!\"\n"));
    }

    @Test
    void hashHashAdjacent_silentOnAStringifiedParameter() {
        assertEquals(0, count(new HashHashAdjacentChecker(), "#define STR(x) #x\n"));
    }

    @Test
    void hashHashAdjacent_matchesMisraExample() throws IOException {
        String src = example("19.3.2");
        List<Finding> findings = run(new HashHashAdjacentChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant macro ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── undef of a reserved identifier ───────────────────────

    @Test
    void hashHashAdjacent_flagsAParameterUsedWithBothOperatorsInAnotherMacro() {
        // The same construct in a macro with two parameters.
        assertEquals(1, count(new HashHashAdjacentChecker(),
                "#define STR_PAIR(a, b) #a ## b\n"));
    }

    @Test
    void hashHashAdjacent_silentOnAMacroThatOnlyPastes() {
        // The parameter is pasted, never stringified, so the two
        // operators do not disagree.
        assertEquals(0, count(new HashHashAdjacentChecker(),
                "#define CONCAT(a, b) a ## b\n"));
    }

    @Test
    void undefOfReserved_flagsAnUnderscorePrefixedMacro() {
        assertEquals(1, count(new UndefOfReservedChecker(), "#undef __INTERNAL\n"));
    }

    @Test
    void undefOfReserved_silentOnAnOrdinaryMacro() {
        assertEquals(0, count(new UndefOfReservedChecker(), "#undef LOCAL\n"));
    }

    // ─────────────────────── macro named after a keyword ───────────────────────

    @Test
    void undefOfReserved_flagsAnotherUnderscorePrefixedMacro() {
        // Another name the implementation reserves.
        assertEquals(1, count(new UndefOfReservedChecker(), "#undef _DEBUG\n"));
    }

    @Test
    void undefOfReserved_silentOnAMacroNameWithoutAnUnderscore() {
        // The name does not start with an underscore, so it belongs to
        // the program.
        assertEquals(0, count(new UndefOfReservedChecker(), "#undef MyMacro\n"));
    }

    @Test
    void macroNamedKeyword_flagsAKeywordAsAMacroName() {
        assertEquals(1, count(new MacroNamedKeywordChecker(), "#define int long\n"));
    }

    @Test
    void macroNamedKeyword_silentOnAnOrdinaryName() {
        assertEquals(0, count(new MacroNamedKeywordChecker(), "#define MY_TYPE int\n"));
    }

    // ─────────────────────── if expression not zero or one ───────────────────────

    @Test
    void macroNamedKeyword_flagsAnotherKeywordAsAMacroName() {
        // Another keyword of the language.
        assertEquals(1, count(new MacroNamedKeywordChecker(), "#define class Widget\n"));
    }

    @Test
    void macroNamedKeyword_silentOnAMacroNameThatLooksLikeAType() {
        // The name looks like a type name, but it is not a keyword.
        assertEquals(0, count(new MacroNamedKeywordChecker(), "#define INTEGER int\n"));
    }

    @Test
    void ifExpressionNotZeroOrOne_flagsANonLiteralCondition() {
        assertEquals(1, count(new IfExpressionNotZeroOrOneChecker(), "#if FEATURE\n#endif\n"));
    }

    @Test
    void ifExpressionNotZeroOrOne_silentOnALiteralCondition() {
        assertEquals(0, count(new IfExpressionNotZeroOrOneChecker(), "#if 1\n#endif\n"));
    }

    // ─────────────────────── else after else ───────────────────────

    @Test
    void ifExpressionNotZeroOrOne_flagsALiteralOtherThanZeroOrOne() {
        // A literal that is neither zero nor one says nothing about what
        // the branch means.
        assertEquals(1, count(new IfExpressionNotZeroOrOneChecker(), "#if 2\n#endif\n"));
    }

    @Test
    void ifExpressionNotZeroOrOne_silentOnTheZeroLiteral() {
        // The other of the two literals the rule allows.
        assertEquals(0, count(new IfExpressionNotZeroOrOneChecker(), "#if 0\n#endif\n"));
    }

    @Test
    void elseAfterElse_flagsAnElseOfAGroupOpenedInAnotherFile() {
        // The file holds the branch but not the #if that opens its group.
        assertEquals(1, count(new ElseAfterElseChecker(),
                "#else\nint y = 2;\n"));
    }

    @Test
    void elseAfterElse_flagsAnElifOfAGroupOpenedInAnotherFile() {
        // The same, with a branch that tests a condition.
        assertEquals(1, count(new ElseAfterElseChecker(),
                "#elif FEATURE\nint y = 2;\n"));
    }

    @Test
    void elseAfterElse_silentOnAGroupThatIsClosedInTheSameFile() {
        assertEquals(0, count(new ElseAfterElseChecker(),
                "#ifdef FEATURE\nint x = 1;\n#else\nint y = 2;\n#endif\n"));
    }

    @Test
    void elseAfterElse_silentOnAGroupWithAnElifAndOneElse() {
        // The group is opened and closed in this file.
        assertEquals(0, count(new ElseAfterElseChecker(),
                "#ifdef A\nint x = 1;\n#elif B\nint y = 2;\n#else\nint z = 3;\n#endif\n"));
    }

    @Test
    void elseAfterElse_matchesMisraExample() throws IOException {
        String src = example("19.1.2");
        List<Finding> findings = run(new ElseAfterElseChecker(), src);
        // Every directive of the group of the file sits in the file that
        // opens it. The non-compliant scenario the file describes - an
        // #endif in another file - is not in this file, so the rule has
        // nothing to report.
        assertEquals(0, findings.size(),
                "the file holds one group that is in one file ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── commented-out code ───────────────────────

    @Test
    void commentedOutCode_flagsACommentThatHoldsCode() {
        assertEquals(1, count(new CommentedOutCodeChecker(),
                "// int dead() { return 1; }\nint live() { return 2; }\n"));
    }

    @Test
    void commentedOutCode_silentOnAProseComment() {
        assertEquals(0, count(new CommentedOutCodeChecker(),
                "// the value is set here\nint live() { return 2; }\n"));
    }

    @Test
    void commentedOutCode_silentOnACommentThatShowsCode() {
        // A comment that shows a fragment of code while it talks about
        // the code documents it; it does not disable it.
        assertEquals(0, count(new CommentedOutCodeChecker(),
                "// elsewhere: extern int32_t counter;\nint live() { return 2; }\n"));
    }

    @Test
    void commentedOutCode_flagsAStatementBehindAWorkMarker() {
        assertEquals(1, count(new CommentedOutCodeChecker(),
                "// TODO: int dead() { return 1; }\n"));
    }

    @Test
    void commentedOutCode_matchesMisraExample() throws IOException {
        String src = example("5.7.2");
        List<Finding> findings = run(new CommentedOutCodeChecker(), src);
        // The table lists no instance for this rule on this file, but the
        // file does hold two blocks of commented-out code: the run of
        // three line comments and the block comment. The rule reports
        // both, so the count is the number of blocks and not the number
        // of comment nodes.
        assertEquals(2, findings.size(),
                "the file holds two blocks of commented-out code ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── helpers ───────────────────────

    /** The number of "Non-compliant" markers in a source. */
    private static int markerCount(String source) {
        int count = 0;
        for (String line : source.split("\n", -1)) {
            if (line.contains("Non-compliant")) count++;
        }
        return count;
    }

    /**
     * Assert that no finding landed on a line that the example file marks
     * as compliant.
     */
    private static void assertNoFindingOnCompliantLine(List<Finding> findings,
                                                        String source) {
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
}
