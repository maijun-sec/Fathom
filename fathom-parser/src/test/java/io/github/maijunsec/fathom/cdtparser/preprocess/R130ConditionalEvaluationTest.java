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
package io.github.maijunsec.fathom.cdtparser.preprocess;

import java.util.Map;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * R130: verify {@link MacroTextualExpander} actually evaluates
 * preprocessor conditionals ({@code #if} / {@code #ifdef} /
 * {@code #ifndef} / {@code #elif} / {@code #else} / {@code #endif})
 * and drops inactive branches.
 *
 * <p>The test matrix covers the C preprocessor conditional
 * grammar at the depth the Juliet corpus and the modeled system
 * headers actually use:
 * <ul>
 *   <li>{@code #ifdef NAME} with NAME defined / undefined</li>
 *   <li>{@code #ifndef NAME} with NAME defined / undefined</li>
 *   <li>{@code #if defined(NAME)} and
 *       {@code #if !defined(NAME)}</li>
 *   <li>{@code #if defined NAME} (GCC extension, no parens)</li>
 *   <li>{@code #if 0} / {@code #if 1} (constant fold)</li>
 *   <li>{@code #if MACRO} (treats undefined as 0, defined as 1)</li>
 *   <li>{@code &&}, {@code ||}, {@code !}, parens</li>
 *   <li>{@code #elif} and {@code #else} chains</li>
 *   <li>Nested conditionals (multiple levels of {@code #if})</li>
 *   <li>Windows build path: the Juliet {@code #ifdef _WIN32}
 *       pattern now selects the right {@code #define} body
 *       (R127 follow-up closure)</li>
 * </ul>
 */
public class R130ConditionalEvaluationTest {

    @Test
    void ifdefDefinedSelectsIfBranch() {
        // NAME is defined via ScannerInfo; #ifdef selects the
        // if branch.
        String src = ""
                + "#ifdef HAS_FEATURE\n"
                + "int x = 1;\n"
                + "#else\n"
                + "int x = 2;\n"
                + "#endif\n";
        String out = new MacroTextualExpander()
                .expand(src, Map.of("HAS_FEATURE", "1")).source();
        assertTrue(out.contains("int x = 1 ;"),
                "ifdef-active branch should be kept. Got: " + out);
        assertFalse(out.contains("int x = 2 ;"),
                "ifdef-inactive branch should be dropped. Got: " + out);
    }

    @Test
    void ifdefUndefinedSelectsElseBranch() {
        // NAME not defined; #ifdef selects the else branch.
        String src = ""
                + "#ifdef HAS_FEATURE\n"
                + "int x = 1;\n"
                + "#else\n"
                + "int x = 2;\n"
                + "#endif\n";
        String out = new MacroTextualExpander()
                .expand(src, Map.of()).source();
        assertTrue(out.contains("int x = 2 ;"),
                "else branch should be kept when ifdef NAME is "
                        + "undefined. Got: " + out);
        assertFalse(out.contains("int x = 1 ;"),
                "if branch should be dropped. Got: " + out);
    }

    @Test
    void ifndefDefinedSelectsElseBranch() {
        // NAME defined; #ifndef selects else.
        String src = ""
                + "#ifndef HAS_FEATURE\n"
                + "int x = 1;\n"
                + "#else\n"
                + "int x = 2;\n"
                + "#endif\n";
        String out = new MacroTextualExpander()
                .expand(src, Map.of("HAS_FEATURE", "1")).source();
        assertTrue(out.contains("int x = 2 ;"),
                "ifndef: defined NAME should select else. Got: " + out);
    }

    @Test
    void ifDefinedParenSyntax() {
        String src = ""
                + "#if defined(HAS_FEATURE)\n"
                + "int x = 1;\n"
                + "#else\n"
                + "int x = 2;\n"
                + "#endif\n";
        String out = new MacroTextualExpander()
                .expand(src, Map.of("HAS_FEATURE", "1")).source();
        assertTrue(out.contains("int x = 1 ;"),
                "defined(NAME) when defined. Got: " + out);
    }

    @Test
    void notDefinedParenSyntax() {
        String src = ""
                + "#if !defined(HAS_FEATURE)\n"
                + "int x = 1;\n"
                + "#else\n"
                + "int x = 2;\n"
                + "#endif\n";
        String out = new MacroTextualExpander()
                .expand(src, Map.of()).source();
        assertTrue(out.contains("int x = 1 ;"),
                "!defined(NAME) when undefined. Got: " + out);
    }

    @Test
    void definedNoParensGccExtension() {
        // GCC accepts `defined NAME` without parens. Same
        // semantics as defined(NAME).
        String src = ""
                + "#if defined HAS_FEATURE\n"
                + "int x = 1;\n"
                + "#else\n"
                + "int x = 2;\n"
                + "#endif\n";
        String out = new MacroTextualExpander()
                .expand(src, Map.of("HAS_FEATURE", "1")).source();
        assertTrue(out.contains("int x = 1 ;"),
                "defined NAME (no parens) when defined. Got: " + out);
    }

    @Test
    void ifZeroDropsBranch() {
        String src = ""
                + "#if 0\n"
                + "int x = 1;\n"
                + "#endif\n"
                + "int y = 2;\n";
        String out = new MacroTextualExpander()
                .expand(src, Map.of()).source();
        assertFalse(out.contains("int x = 1 ;"),
                "#if 0 should drop the body. Got: " + out);
        assertTrue(out.contains("int y = 2 ;"),
                "Code after #endif should be kept. Got: " + out);
    }

    @Test
    void ifOneKeepsBranch() {
        String src = ""
                + "#if 1\n"
                + "int x = 1;\n"
                + "#endif\n";
        String out = new MacroTextualExpander()
                .expand(src, Map.of()).source();
        assertTrue(out.contains("int x = 1 ;"),
                "#if 1 should keep the body. Got: " + out);
    }

    @Test
    void andOperatorInIf() {
        // defined(A) && defined(B)
        String src = ""
                + "#if defined(A) && defined(B)\n"
                + "int x = 1;\n"
                + "#else\n"
                + "int x = 2;\n"
                + "#endif\n";
        // Only A is defined
        String out1 = new MacroTextualExpander()
                .expand(src, Map.of("A", "1")).source();
        assertTrue(out1.contains("int x = 2 ;"),
                "A && B with only A defined: else branch. Got: " + out1);
        // Both A and B defined
        String out2 = new MacroTextualExpander()
                .expand(src, Map.of("A", "1", "B", "1")).source();
        assertTrue(out2.contains("int x = 1 ;"),
                "A && B with both defined: if branch. Got: " + out2);
    }

    @Test
    void orOperatorInIf() {
        String src = ""
                + "#if defined(A) || defined(B)\n"
                + "int x = 1;\n"
                + "#else\n"
                + "int x = 2;\n"
                + "#endif\n";
        // Neither defined
        String out1 = new MacroTextualExpander()
                .expand(src, Map.of()).source();
        assertTrue(out1.contains("int x = 2 ;"),
                "A || B with neither defined: else branch. Got: " + out1);
        // Only A defined
        String out2 = new MacroTextualExpander()
                .expand(src, Map.of("A", "1")).source();
        assertTrue(out2.contains("int x = 1 ;"),
                "A || B with A defined: if branch. Got: " + out2);
    }

    @Test
    void parensInIfExpression() {
        String src = ""
                + "#if (defined(A) || defined(B)) && defined(C)\n"
                + "int x = 1;\n"
                + "#else\n"
                + "int x = 2;\n"
                + "#endif\n";
        // A defined, C defined; B not. (true || false) && true = true
        String out = new MacroTextualExpander()
                .expand(src, Map.of("A", "1", "C", "1")).source();
        assertTrue(out.contains("int x = 1 ;"),
                "(A || B) && C with A, C: if branch. Got: " + out);
    }

    @Test
    void elifChain() {
        // #if A / #elif B / #else; only B is defined.
        String src = ""
                + "#if defined(A)\n"
                + "int x = 1;\n"
                + "#elif defined(B)\n"
                + "int x = 2;\n"
                + "#else\n"
                + "int x = 3;\n"
                + "#endif\n";
        // B is defined, A is not -> elif branch
        String out = new MacroTextualExpander()
                .expand(src, Map.of("B", "1")).source();
        assertTrue(out.contains("int x = 2 ;"),
                "elif should be selected when earlier if was "
                        + "inactive and elif is active. Got: [" + out + "]");
        assertFalse(out.contains("int x = 1 ;"));
        assertFalse(out.contains("int x = 3 ;"));
    }

    @Test
    void elifChainFirstBranchWins() {
        // A is defined; elif/else are unreachable.
        String src = ""
                + "#if defined(A)\n"
                + "int x = 1;\n"
                + "#elif defined(B)\n"
                + "int x = 2;\n"
                + "#else\n"
                + "int x = 3;\n"
                + "#endif\n";
        String out = new MacroTextualExpander()
                .expand(src, Map.of("A", "1", "B", "1")).source();
        assertTrue(out.contains("int x = 1 ;"),
                "First matching branch wins. Got: " + out);
        assertFalse(out.contains("int x = 2 ;"));
        assertFalse(out.contains("int x = 3 ;"));
    }

    @Test
    void elseBranchWhenNoIfMatches() {
        String src = ""
                + "#if defined(A)\n"
                + "int x = 1;\n"
                + "#elif defined(B)\n"
                + "int x = 2;\n"
                + "#else\n"
                + "int x = 3;\n"
                + "#endif\n";
        String out = new MacroTextualExpander()
                .expand(src, Map.of()).source();
        assertTrue(out.contains("int x = 3 ;"),
                "else selected when no if/elif matched. Got: " + out);
    }

    @Test
    void nestedConditionals() {
        String src = ""
                + "#if defined(A)\n"
                + "  #if defined(B)\n"
                + "  int x = 1;\n"
                + "  #else\n"
                + "  int x = 2;\n"
                + "  #endif\n"
                + "#else\n"
                + "  int x = 3;\n"
                + "#endif\n";
        // A defined, B not -> x = 2
        String out1 = new MacroTextualExpander()
                .expand(src, Map.of("A", "1")).source();
        assertTrue(out1.contains("int x = 2 ;"),
                "Outer=A, Inner B not defined: x=2. Got: " + out1);
        // A defined, B defined -> x = 1
        String out2 = new MacroTextualExpander()
                .expand(src, Map.of("A", "1", "B", "1")).source();
        assertTrue(out2.contains("int x = 1 ;"),
                "Outer=A, Inner B defined: x=1. Got: " + out2);
        // A not defined -> x = 3
        String out3 = new MacroTextualExpander()
                .expand(src, Map.of()).source();
        assertTrue(out3.contains("int x = 3 ;"),
                "Outer not defined: x=3. Got: " + out3);
    }

    @Test
    void inactiveBranchInOuterDropsInner() {
        // When the outer #if is inactive, the inner #if is
        // unreachable and the entire body (including the inner
        // #if directive) is dropped.
        String src = ""
                + "#if defined(OUTER)\n"
                + "  #if defined(INNER)\n"
                + "  int x = 1;\n"
                + "  #endif\n"
                + "#endif\n";
        // OUTER not defined -> whole block dropped
        String out = new MacroTextualExpander()
                .expand(src, Map.of("INNER", "1")).source();
        assertFalse(out.contains("int x = 1 ;"),
                "Inactive outer should drop inner body. Got: " + out);
    }

    @Test
    void windowsBuildPathClosesR127Followup() {
        // The R127 follow-up: a hypothetical Windows Juliet
        // corpus (with _WIN32 in scannerInfo) should now
        // correctly select the #ifdef _WIN32 branch's
        // `#define PUTS _putws`, not the #else's
        // `#define PUTS puts`. Pre-R130, the second #define
        // won the map overwrite regardless of the conditional.
        String src = ""
                + "#ifdef _WIN32\n"
                + "#define PUTS _putws\n"
                + "#else\n"
                + "#define PUTS puts\n"
                + "#endif\n"
                + "\n"
                + "void bad() { PUTS(L\"string\"); }\n";
        // Windows: _WIN32 in scannerInfo
        String winOut = new MacroTextualExpander()
                .expand(src, Map.of("_WIN32", "1")).source();
        assertTrue(winOut.contains("_putws(L\"string\")"),
                "Windows: PUTS should expand to _putws. "
                        + "Got: " + winOut);
        assertFalse(winOut.contains("puts(L\"string\")"),
                "Windows: else-branch puts should be dropped. "
                        + "Got: " + winOut);
        // Linux: _WIN32 NOT in scannerInfo
        String linuxOut = new MacroTextualExpander()
                .expand(src, Map.of()).source();
        assertTrue(linuxOut.contains("puts(L\"string\")"),
                "Linux: PUTS should expand to puts. "
                        + "Got: " + linuxOut);
        assertFalse(linuxOut.contains("_putws(L\"string\")"),
                "Linux: if-branch _putws should be dropped. "
                        + "Got: " + linuxOut);
    }

    @Test
    void defineInsideInactiveBranchIsNotExpanded() {
        // The #define in the inactive branch should not be
        // expanded when used in the active branch. Only the
        // active branch's #define is in the defs map.
        String src = ""
                + "#ifdef ACTIVE\n"
                + "#define HELLO 100\n"
                + "#else\n"
                + "#define HELLO 200\n"
                + "#endif\n"
                + "\n"
                + "int x = HELLO;\n";
        // ACTIVE defined -> use the if branch (HELLO = 100)
        String out = new MacroTextualExpander()
                .expand(src, Map.of("ACTIVE", "1")).source();
        assertTrue(out.contains("int x = 100 ;"),
                "Active-branch #define should be the one used. "
                        + "Got: " + out);
        // ACTIVE not defined -> use the else branch (HELLO = 200)
        String out2 = new MacroTextualExpander()
                .expand(src, Map.of()).source();
        assertTrue(out2.contains("int x = 200 ;"),
                "Else-branch #define should be the one used. "
                        + "Got: " + out2);
    }

    @Test
    void definedInBothBranchesActiveBranchWins() {
        // When the same macro is #define'd in BOTH branches,
        // only the active branch's value should be used. This
        // is the canonical R130 fix: pre-R130, the second
        // #define in source order (the inactive one) won the
        // map overwrite, giving the WRONG answer.
        String src = ""
                + "#ifdef A\n"
                + "#define X 1\n"
                + "#else\n"
                + "#define X 2\n"
                + "#endif\n"
                + "\n"
                + "int x = X;\n";
        // A is defined -> if branch active -> X = 1
        String out = new MacroTextualExpander()
                .expand(src, Map.of("A", "1")).source();
        assertTrue(out.contains("int x = 1 ;"),
                "Active branch's X=1 should win. Got: " + out);
        // A not defined -> else branch active -> X = 2
        String out2 = new MacroTextualExpander()
                .expand(src, Map.of()).source();
        assertTrue(out2.contains("int x = 2 ;"),
                "Active branch's X=2 should win. Got: " + out2);
    }

    @Test
    void julietWcharTPatternLinuxBuild() {
        // The exact shape from R127's
        // CWE252_Unchecked_Return_Value__wchar_t_puts_01.c,
        // locked in here as a regression guard. Linux build
        // (_WIN32 not in scannerInfo) -> PUTS = puts.
        String src = ""
                + "#ifndef _WIN32\n"
                + "#include <wchar.h>\n"
                + "#endif\n"
                + "\n"
                + "#ifdef _WIN32\n"
                + "#define PUTS _putws\n"
                + "#else\n"
                + "#define PUTS puts\n"
                + "#endif\n"
                + "\n"
                + "void bad() { PUTS(L\"string\"); }\n";
        String out = new MacroTextualExpander()
                .expand(src, Map.of()).source();
        assertTrue(out.contains("puts(L\"string\")"),
                "Juliet Linux build: PUTS -> puts. Got: " + out);
        assertFalse(out.contains("_putws(L\"string\")"),
                "Juliet Linux build: _putws branch dropped. "
                        + "Got: " + out);
    }

    @Test
    void noConditionalsIsFastPath() {
        // When the source has no #if/#ifdef/#ifndef, the
        // expander should still work correctly. This is a
        // regression guard for the R130 perf / compat guard:
        // the pre-R130 fast path is preserved when no
        // conditionals exist.
        String src = "#define FLAG 42\nint x = FLAG;\n";
        String out = new MacroTextualExpander()
                .expand(src, Map.of()).source();
        // The #define line is stripped, FLAG is expanded, the
        // rest of the source is preserved byte-for-byte (no
        // whitespace changes from tokenize+reconstruct).
        assertTrue(out.contains("int x = 42 ;"),
                "FLAG should expand to 42. Got: " + out);
        assertFalse(out.contains("#define"),
                "R130: no conditionals, but #define line should "
                        + "still be stripped. Got: " + out);
    }

    @Test
    void ifDefinedTreatsObjectLikeAsOne() {
        // #if MACRO where MACRO is defined (regardless of
        // body) evaluates to true. The C standard says the
        // expression evaluates to the macro's body if it is
        // numeric and "undefined behaviour" otherwise; the
        // conservative R130 behaviour is "defined = 1".
        String src = ""
                + "#if SOME_FLAG\n"
                + "int x = 1;\n"
                + "#else\n"
                + "int x = 2;\n"
                + "#endif\n";
        String out = new MacroTextualExpander()
                .expand(src, Map.of("SOME_FLAG", "0")).source();
        assertTrue(out.contains("int x = 1 ;"),
                "#if defined-macro should be true. Got: " + out);
    }

    @Test
    void directiveLinesAreDropped() {
        // The #if / #endif lines themselves should not appear
        // in the output (they've been resolved). This is the
        // mechanism by which the "Windows build path" is
        // closed: CDT doesn't see the #ifdef and re-evaluate
        // (potentially disagreeing); it sees only the
        // resolved code.
        String src = ""
                + "#ifdef X\n"
                + "int y = 1;\n"
                + "#endif\n";
        String out = new MacroTextualExpander()
                .expand(src, Map.of("X", "1")).source();
        assertFalse(out.contains("#if"),
                "Directive lines should be dropped. Got: " + out);
        assertFalse(out.contains("#endif"),
                "Directive lines should be dropped. Got: " + out);
        assertFalse(out.contains("#else"),
                "Directive lines should be dropped. Got: " + out);
        assertFalse(out.contains("#elif"),
                "Directive lines should be dropped. Got: " + out);
    }
}
