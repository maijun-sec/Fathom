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
import io.github.maijunsec.fathom.style.ast.AstChecker;
import io.github.maijunsec.fathom.tac.ir.SourceLocation;

/**
 * Tests for the lexical and naming rules.
 *
 * <p>Every rule gets a positive test - a snippet that must produce
 * exactly the expected number of findings - and a negative test - a
 * snippet that must produce none.</p>
 *
 * <p>The rules that a MISRA C++:2023 example file covers are checked
 * against that file as well. The example files mark the non-compliant
 * instances with a "Non-compliant" comment and the compliant ones with a
 * "Compliant" comment; the number of findings must be the number of
 * non-compliant <em>instances</em>, and no finding may land on a line
 * that is marked compliant only. The number of "Non-compliant"
 * <em>markers</em> is larger, because the file also carries a section
 * header that starts with the same words.</p>
 */
class LexicalRulesTest {

    /** The directory that holds the MISRA C++:2023 example files. */
    private static final Path EXAMPLES = Paths.get(
            "D:\\work\\workspace\\idea\\engine\\Fathom",
            "fathom-rules", "docs", "misra-cpp-2023", "testcases");

    private static String example(String section) throws IOException {
        return Files.readString(EXAMPLES.resolve(section + ".cpp"));
    }

    // ─────────────────────── octal constant ───────────────────────

    @Test
    void octalConstant_flagsOctalLiteral() {
        assertEquals(1, count(new OctalConstantChecker(), "int x = 010;"));
    }

    @Test
    void octalConstant_silentOnDecimalAndHex() {
        assertEquals(0, count(new OctalConstantChecker(), "int x = 10; int y = 0x1F;"));
    }

    @Test
    void octalConstant_silentOnAPlainZero() {
        assertEquals(0, count(new OctalConstantChecker(), "int x = 0;"));
    }

    @Test
    void octalConstant_matchesMisraExample() throws IOException {
        String src = example("5.13.3");
        List<Finding> findings = run(new OctalConstantChecker(), src);
        assertEquals(3, findings.size(),
                "the file holds three non-compliant octal constants ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── multi-character literal ───────────────────────

    @Test
    void multiCharLiteral_flagsMultiCharacterConstant() {
        assertEquals(1, count(new MultiCharLiteralChecker(), "int x = 'ab';"));
    }

    @Test
    void multiCharLiteral_silentOnSingleCharacter() {
        assertEquals(0, count(new MultiCharLiteralChecker(),
                "char c = 'a'; char e = '\\n'; char h = '\\x41';"));
    }

    @Test
    void multiCharLiteral_flagsMultiCharacterConstantInACharVariable() {
        assertEquals(1, count(new MultiCharLiteralChecker(), "char c = 'ab';"));
    }

    @Test
    void multiCharLiteral_silentOnASingleCharacter() {
        assertEquals(0, count(new MultiCharLiteralChecker(), "char c = 'a';"));
    }

    // ─────────────────────── integer literal suffix ───────────────────────

    @Test
    void integerLiteralSuffix_flagsUnsignedTargetWithoutSuffix() {
        assertEquals(1, count(new IntegerLiteralSuffixChecker(),
                "unsigned int x = 1;"));
    }

    @Test
    void integerLiteralSuffix_silentOnSuffixedOrSignedTarget() {
        assertEquals(0, count(new IntegerLiteralSuffixChecker(),
                "unsigned int x = 1U; int y = 1;"));
    }

    @Test
    void integerLiteralSuffix_silentOnTheLowercaseUnsignedSuffix() {
        assertEquals(0, count(new IntegerLiteralSuffixChecker(),
                "unsigned int x = 1u;"));
    }

    @Test
    void integerLiteralSuffix_matchesMisraExample() throws IOException {
        String src = example("5.13.4");
        List<Finding> findings = run(new IntegerLiteralSuffixChecker(), src);
        assertEquals(2, findings.size(),
                "the file holds two non-compliant constants ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── long literal suffix ───────────────────────

    @Test
    void longLiteralSuffix_flagsLowercaseLongSuffix() {
        assertEquals(1, count(new LongLiteralSuffixChecker(), "long x = 100l;"));
    }

    @Test
    void longLiteralSuffix_silentOnUppercaseLongSuffix() {
        assertEquals(0, count(new LongLiteralSuffixChecker(), "long x = 100L;"));
    }

    @Test
    void longLiteralSuffix_silentOnALiteralWithoutASuffix() {
        assertEquals(0, count(new LongLiteralSuffixChecker(), "int x = 100;"));
    }

    @Test
    void longLiteralSuffix_matchesMisraExample() throws IOException {
        String src = example("5.13.5");
        List<Finding> findings = run(new LongLiteralSuffixChecker(), src);
        assertEquals(3, findings.size(),
                "the file holds three non-compliant literals ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── floating suffix mixing ───────────────────────

    @Test
    void floatingSuffixMixing_flagsMixedSuffix() {
        assertEquals(1, count(new FloatingSuffixMixingChecker(), "double x = 1.5lf;"));
    }

    @Test
    void floatingSuffixMixing_silentOnSingleSuffix() {
        assertEquals(0, count(new FloatingSuffixMixingChecker(),
                "double x = 1.5f; double y = 1.5L;"));
    }

    @Test
    void floatingSuffixMixing_flagsMixedSuffixInUpperCase() {
        assertEquals(1, count(new FloatingSuffixMixingChecker(), "double x = 1.5LF;"));
    }

    @Test
    void floatingSuffixMixing_silentOnAFloatWithASingleSuffix() {
        assertEquals(0, count(new FloatingSuffixMixingChecker(), "float x = 1.5F;"));
    }

    // ─────────────────────── bare zero literal ───────────────────────

    @Test
    void bareZeroLiteral_flagsZeroThatInitialisesAPointer() {
        assertEquals(1, count(new BareZeroLiteralChecker(), "int* p = 0;"));
    }

    @Test
    void bareZeroLiteral_silentOnNullptrAndOnIntegerZero() {
        assertEquals(0, count(new BareZeroLiteralChecker(),
                "int* p = nullptr; int q = 0;"));
    }

    @Test
    void bareZeroLiteral_silentOnAComparisonAgainstANonZeroValue() {
        assertEquals(0, count(new BareZeroLiteralChecker(),
                "void f(int* p) { if (p == 1) { } }"));
    }

    @Test
    void bareZeroLiteral_matchesMisraExample() throws IOException {
        String src = example("7.11.1");
        List<Finding> findings = run(new BareZeroLiteralChecker(), src);
        assertEquals(2, findings.size(),
                "the file holds two non-compliant null pointer constants ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── hexadecimal floating literal ───────────────────────

    @Test
    void hexFloatLiteral_flagsHexadecimalFloat() {
        assertEquals(1, count(new HexFloatLiteralChecker(), "double x = 0x1p3;"));
    }

    @Test
    void hexFloatLiteral_silentOnDecimalFloat() {
        assertEquals(0, count(new HexFloatLiteralChecker(), "double x = 1.5;"));
    }

    @Test
    void hexFloatLiteral_flagsHexadecimalFloatInUpperCase() {
        assertEquals(1, count(new HexFloatLiteralChecker(), "double x = 0X1p3;"));
    }

    @Test
    void hexFloatLiteral_silentOnAHexadecimalInteger() {
        assertEquals(0, count(new HexFloatLiteralChecker(), "long x = 0x1F;"));
    }

    // ─────────────────────── magic number ───────────────────────

    @Test
    void numericLiteral_flagsMagicNumber() {
        assertEquals(1, count(new NumericLiteralChecker(), "int timeout = 30;"));
    }

    @Test
    void numericLiteral_silentOnSmallConstants() {
        assertEquals(0, count(new NumericLiteralChecker(),
                "int count = 0; int one = 1; int two = 2;"));
    }

    @Test
    void numericLiteral_flagsAnotherMagicNumber() {
        assertEquals(1, count(new NumericLiteralChecker(), "int timeout = 60;"));
    }

    @Test
    void numericLiteral_silentOnAValueBelowTheThreshold() {
        assertEquals(0, count(new NumericLiteralChecker(), "int count = 9;"));
    }

    // ─────────────────────── C-style comment ───────────────────────

    @Test
    void cStyleComment_flagsBlockComment() {
        assertEquals(1, count(new CStyleCommentChecker(), "/* a block */ int x = 1;"));
    }

    @Test
    void cStyleComment_silentOnLineComment() {
        assertEquals(0, count(new CStyleCommentChecker(), "// a line comment\nint x = 1;"));
    }

    @Test
    void cStyleComment_flagsBlockCommentInsideAFunction() {
        assertEquals(1, count(new CStyleCommentChecker(),
                "void f() { /* a block */ int x = 1; (void)x; }"));
    }

    @Test
    void cStyleComment_silentOnTwoLineComments() {
        assertEquals(0, count(new CStyleCommentChecker(),
                "// one\n// two\nint x = 1;"));
    }

    // ─────────────────────── nested comment ───────────────────────

    @Test
    void nestedComment_flagsCommentInsideComment() {
        assertEquals(1, count(new NestedCommentChecker(),
                "/* outer /* inner */ int x = 1;"));
    }

    @Test
    void nestedComment_silentOnPlainBlockComment() {
        assertEquals(0, count(new NestedCommentChecker(), "/* outer */ int x = 1;"));
    }

    @Test
    void nestedComment_silentOnTwoBlockComments() {
        assertEquals(0, count(new NestedCommentChecker(), "/* one */ /* two */ int x = 1;"));
    }

    @Test
    void nestedComment_reportsTheLineOfTheNestedOpener() {
        List<Finding> findings = run(new NestedCommentChecker(),
                "/* outer\n * inner /* nested\n */\nint x = 1;");
        assertEquals(1, findings.size(), ":: " + messages(findings));
        assertFindingOnLine(findings, 2,
                "the nested opener is on the second line, not on the line the "
                        + "comment starts on");
    }

    @Test
    void nestedComment_matchesMisraExample() throws IOException {
        String src = example("5.7.1");
        List<Finding> findings = run(new NestedCommentChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant nested comment ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
        assertFindingOnLine(findings, lineOf(src, "/* nested"),
                "the finding sits on the line the nested opener is on");
    }

    // ─────────────────────── line splice in a comment ───────────────────────

    @Test
    void lineSpliceInComment_flagsSplicedLineComment() {
        assertEquals(1, count(new LineSpliceInCommentChecker(),
                "// spliced \\\nint x = 1;"));
    }

    @Test
    void lineSpliceInComment_silentOnPlainLineComment() {
        assertEquals(0, count(new LineSpliceInCommentChecker(),
                "// plain\nint x = 1;"));
    }

    @Test
    void lineSpliceInComment_silentOnASpliceInCode() {
        assertEquals(0, count(new LineSpliceInCommentChecker(),
                "int x = 1 + \\\n2;"));
    }

    @Test
    void lineSpliceInComment_reportsTheLineTheSpliceHides() {
        List<Finding> findings = run(new LineSpliceInCommentChecker(),
                "// spliced \\\nint x = 1;");
        assertEquals(1, findings.size(), ":: " + messages(findings));
        assertFindingOnLine(findings, 2,
                "the second line is the one the splice pulls into the comment, "
                        + "not the line the comment starts on");
    }

    @Test
    void lineSpliceInComment_matchesMisraExample() throws IOException {
        String src = example("5.7.3");
        List<Finding> findings = run(new LineSpliceInCommentChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant splice ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
        assertFindingOnLine(findings, lineOf(src, "extern int32_t bad;"),
                "the finding sits on the line the splice hides");
    }

    // ─────────────────────── unterminated escape ───────────────────────

    @Test
    void unterminatedOctalEscape_flagsEscapeWithoutDigit() {
        assertEquals(1, count(new UnterminatedOctalEscapeChecker(), "char c = '\\xZZ';"));
    }

    @Test
    void unterminatedOctalEscape_silentOnTerminatedEscape() {
        assertEquals(0, count(new UnterminatedOctalEscapeChecker(),
                "char c = '\\x41'; char d = '\\n'; const char* s = \"a\\0b\";"));
    }

    @Test
    void unterminatedOctalEscape_silentOnALiteralWithAValidEscape() {
        assertEquals(0, count(new UnterminatedOctalEscapeChecker(),
                "const char* s = \"a\\tb\";"));
    }

    @Test
    void unterminatedOctalEscape_matchesMisraExample() throws IOException {
        String src = example("5.13.2");
        List<Finding> findings = run(new UnterminatedOctalEscapeChecker(), src);
        assertEquals(2, findings.size(),
                "the file holds two non-compliant escape sequences ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── trigraph ───────────────────────

    @Test
    void trigraph_flagsTrigraphSequence() {
        assertEquals(1, count(new TrigraphChecker(), "int a = 1;\nint b = (a ??! 2);\n"));
    }

    @Test
    void trigraph_silentOnPlainSource() {
        assertEquals(0, count(new TrigraphChecker(), "int a = 1;\nint b = (a | 2);\n"));
    }

    @Test
    void trigraph_silentOnAQuestionMarkAndAColon() {
        assertEquals(0, count(new TrigraphChecker(), "int a = 1;\nint b = (a ? 2 : 3);\n"));
    }

    @Test
    void trigraph_matchesMisraExample() throws IOException {
        String src = example("5.0.1");
        List<Finding> findings = run(new TrigraphChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant trigraph ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── plain char arithmetic ───────────────────────

    @Test
    void plainCharArithmetic_flagsArithmeticOnPlainChar() {
        assertEquals(1, count(new PlainCharArithmeticChecker(),
                "int f(char c) { return c + 1; }"));
    }

    @Test
    void plainCharArithmetic_silentOnWiderOperand() {
        assertEquals(0, count(new PlainCharArithmeticChecker(),
                "int f(int c) { return c + 1; }"));
    }

    @Test
    void plainCharArithmetic_silentOnWiderOperandWithAnotherOperator() {
        assertEquals(0, count(new PlainCharArithmeticChecker(),
                "int f(int c) { return c * 2; }"));
    }

    @Test
    void plainCharArithmetic_matchesMisraExample() throws IOException {
        String src = example("7.0.3");
        List<Finding> findings = run(new PlainCharArithmeticChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant arithmetic ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── signed and unsigned comparison ───────────────────────

    @Test
    void signedUnsignedComparison_flagsMixedComparison() {
        assertEquals(1, count(new SignedUnsignedComparisonChecker(),
                "int f(int a, unsigned b) { return a < b; }"));
    }

    @Test
    void signedUnsignedComparison_silentOnSameSignedness() {
        assertEquals(0, count(new SignedUnsignedComparisonChecker(),
                "int f(int a, int b) { return a < b; } "
                        + "int g(unsigned a, unsigned b) { return a < b; }"));
    }

    @Test
    void signedUnsignedComparison_silentOnSameSignednessWithAnotherOperator() {
        assertEquals(0, count(new SignedUnsignedComparisonChecker(),
                "int f(int a, int b) { return a >= b; }"));
    }

    @Test
    void signedUnsignedComparison_matchesMisraExample() throws IOException {
        String src = example("7.0.5");
        List<Finding> findings = run(new SignedUnsignedComparisonChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant comparison; its other "
                        + "non-compliant instance adds a signed and an "
                        + "unsigned value, which is not a comparison ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── bitwise operator on a signed value ───────────────────────

    @Test
    void bitwiseOnSigned_flagsBitwiseOnSignedOperand() {
        assertEquals(1, count(new BitwiseOnSignedChecker(),
                "int f(int a, int b) { return a & b; }"));
    }

    @Test
    void bitwiseOnSigned_silentOnUnsignedOperand() {
        assertEquals(0, count(new BitwiseOnSignedChecker(),
                "unsigned f(unsigned a, unsigned b) { return a & b; }"));
    }

    @Test
    void bitwiseOnSigned_silentOnAnUnsignedFirstOperand() {
        assertEquals(0, count(new BitwiseOnSignedChecker(),
                "unsigned f(unsigned a, int b) { return a & b; }"));
    }

    @Test
    void bitwiseOnSigned_matchesMisraExample() throws IOException {
        String src = example("7.0.4");
        List<Finding> findings = run(new BitwiseOnSignedChecker(), src);
        assertEquals(2, findings.size(),
                "the file holds two non-compliant bitwise operations ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── implicit conversion to bool ───────────────────────

    @Test
    void implicitConversionToBool_flagsNonBooleanInitialiser() {
        assertEquals(1, count(new ImplicitConversionToBoolChecker(),
                "bool f(int x) { bool b = x; return b; }"));
    }

    @Test
    void implicitConversionToBool_silentOnBooleanInitialiser() {
        assertEquals(0, count(new ImplicitConversionToBoolChecker(),
                "bool f(int x) { bool b = (x != 0); return b; }"));
    }

    @Test
    void implicitConversionToBool_silentOnABoolVariable() {
        assertEquals(0, count(new ImplicitConversionToBoolChecker(),
                "bool f(bool x) { bool b = x; return b; }"));
    }

    @Test
    void implicitConversionToBool_matchesMisraExample() throws IOException {
        String src = example("7.0.2");
        List<Finding> findings = run(new ImplicitConversionToBoolChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant conversion ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── identifier with a leading underscore ───────────────────────

    @Test
    void identifierLeadingUnderscore_flagsDoubleUnderscorePrefix() {
        assertEquals(1, count(new IdentifierLeadingUnderscoreChecker(),
                "int __reserved = 1;"));
    }

    @Test
    void identifierLeadingUnderscore_flagsUnderscoreFollowedByAnUpperCaseLetter() {
        assertEquals(1, count(new IdentifierLeadingUnderscoreChecker(),
                "int _Reserved = 1;"));
    }

    @Test
    void identifierLeadingUnderscore_flagsAParameterName() {
        assertEquals(1, count(new IdentifierLeadingUnderscoreChecker(),
                "void f(int __param) { (void)__param; }"));
    }

    @Test
    void identifierLeadingUnderscore_silentOnUnderscoreFollowedByALowerCaseLetter() {
        assertEquals(0, count(new IdentifierLeadingUnderscoreChecker(),
                "int _allowed = 1;"));
    }

    @Test
    void identifierLeadingUnderscore_silentOnOrdinaryName() {
        assertEquals(0, count(new IdentifierLeadingUnderscoreChecker(),
                "int local = 1; int other = 2;"));
    }

    @Test
    void identifierLeadingUnderscore_silentOnAnUnderscoreInsideTheName() {
        assertEquals(0, count(new IdentifierLeadingUnderscoreChecker(),
                "int my_local = 1;"));
    }

    @Test
    void identifierLeadingUnderscore_matchesMisraExample() throws IOException {
        String src = example("5.10.1");
        List<Finding> findings = run(new IdentifierLeadingUnderscoreChecker(), src);
        assertEquals(2, findings.size(),
                "the file holds three non-compliant identifiers, two of which "
                        + "start with a reserved form; the third one is only too "
                        + "long (" + markerCount(src) + " \"Non-compliant\" markers, "
                        + "one of which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── identifier with a reserved name ───────────────────────

    @Test
    void identifierReservedWord_flagsReservedName() {
        assertEquals(1, count(new IdentifierReservedWordChecker(),
                "int __reserved = 1;"));
    }

    @Test
    void identifierReservedWord_silentOnAllowedName() {
        assertEquals(0, count(new IdentifierReservedWordChecker(),
                "int _allowed = 1; int ordinary = 2;"));
    }

    @Test
    void identifierReservedWord_silentOnAnUnderscoreInsideTheName() {
        assertEquals(0, count(new IdentifierReservedWordChecker(),
                "int my_name = 1;"));
    }

    @Test
    void identifierReservedWord_matchesMisraExample() throws IOException {
        String src = example("5.10.1");
        List<Finding> findings = run(new IdentifierReservedWordChecker(), src);
        assertEquals(2, findings.size(),
                "the file holds three non-compliant identifiers, two of which "
                        + "use a reserved name; the third one is only too long ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── duplicate case label ───────────────────────

    @Test
    void duplicateCaseLabel_flagsRepeatedLabel() {
        assertEquals(1, count(new DuplicateCaseLabelChecker(),
                "void f(int x) { switch (x) { case 1: break; case 1: break; } }"));
    }

    @Test
    void duplicateCaseLabel_silentOnDistinctLabels() {
        assertEquals(0, count(new DuplicateCaseLabelChecker(),
                "void f(int x) { switch (x) { case 1: break; case 2: break; } }"));
    }

    @Test
    void duplicateCaseLabel_flagsALabelThatRepeatsTheFirstOne() {
        assertEquals(1, count(new DuplicateCaseLabelChecker(),
                "void f(int x) { switch (x) { case 1: break; case 2: break; case 1: break; } }"));
    }

    @Test
    void duplicateCaseLabel_silentOnASwitchWithADefaultLabel() {
        assertEquals(0, count(new DuplicateCaseLabelChecker(),
                "void f(int x) { switch (x) { case 1: break; default: break; } }"));
    }

    // ─────────────────────── case label outside a switch ───────────────────────

    @Test
    void caseOutsideSwitch_flagsLabelWithoutSwitch() {
        assertEquals(1, count(new CaseOutsideSwitchChecker(),
                "void f(int x) { case 1: x = 2; break; }"));
    }

    @Test
    void caseOutsideSwitch_silentOnLabelInSwitch() {
        assertEquals(0, count(new CaseOutsideSwitchChecker(),
                "void f(int x) { switch (x) { case 1: break; } }"));
    }

    @Test
    void caseOutsideSwitch_flagsLabelInANestedBlock() {
        assertEquals(1, count(new CaseOutsideSwitchChecker(),
                "void f(int x) { { case 1: x = 2; break; } }"));
    }

    @Test
    void caseOutsideSwitch_silentOnADefaultLabelOutsideASwitch() {
        assertEquals(0, count(new CaseOutsideSwitchChecker(),
                "void f(int x) { default: x = 2; break; }"));
    }

    // ─────────────────────── macro name collision ───────────────────────

    @Test
    void macroNameCollision_flagsDeclarationNamedLikeAMacro() {
        assertEquals(1, count(new MacroNameCollisionChecker(),
                "int LIMIT = 3;\n#define LIMIT 10\n"));
    }

    @Test
    void macroNameCollision_silentOnDistinctName() {
        assertEquals(0, count(new MacroNameCollisionChecker(),
                "#define LIMIT 10\nint other = 3;\n"));
    }

    @Test
    void macroNameCollision_flagsAFunctionNamedLikeAMacro() {
        assertEquals(1, count(new MacroNameCollisionChecker(),
                "void LIMIT() { }\n#define LIMIT 10\n"));
    }

    @Test
    void macroNameCollision_silentOnANameThatDiffersInCase() {
        assertEquals(0, count(new MacroNameCollisionChecker(),
                "#define LIMIT 10\nint limit = 3;\n"));
    }

    // ─────────────────────── helpers ───────────────────────

    /**
     * Run every rule over the example file that was assigned to it and
     * check that no finding lands on a line the file marks as compliant.
     *
     * <p>The file that belongs to a rule is the one that shows the
     * construct the rule is about; the files that the round assigned
     * differently are checked here for false positives only, because
     * their content does not show the construct at all.</p>
     */
    @Test
    void assignedExampleFiles_holdNoFalsePositive() throws IOException {
        checkAssigned("octal-constant", "5.13.3", new OctalConstantChecker());
        checkAssigned("multi-char-literal", "5.13.4", new MultiCharLiteralChecker());
        checkAssigned("integer-literal-suffix", "5.13.1", new IntegerLiteralSuffixChecker());
        checkAssigned("long-literal-suffix", "5.13.2", new LongLiteralSuffixChecker());
        checkAssigned("floating-suffix-mixing", "5.13.5", new FloatingSuffixMixingChecker());
        checkAssigned("bare-zero-literal", "5.13.6", new BareZeroLiteralChecker());
        checkAssigned("hex-float-literal", "5.13.7", new HexFloatLiteralChecker());
        checkAssigned("numeric-literal", "5.0.1", new NumericLiteralChecker());
        checkAssigned("c-style-comment", "6.0.1", new CStyleCommentChecker());
        checkAssigned("plain-char-arithmetic", "5.7.1", new PlainCharArithmeticChecker());
        checkAssigned("signed-unsigned-comparison", "5.7.2", new SignedUnsignedComparisonChecker());
        checkAssigned("bitwise-on-signed", "5.7.3", new BitwiseOnSignedChecker());
        checkAssigned("implicit-conversion-to-bool", "5.10.1", new ImplicitConversionToBoolChecker());
    }

    /** Run one rule over an assigned example file and check the false positive axis. */
    private static void checkAssigned(String rule, String section, AstChecker checker)
            throws IOException {
        String src = example(section);
        List<Finding> findings = run(checker, src);
        try {
            assertNoFindingOnCompliantLine(findings, src);
        } catch (AssertionError ex) {
            throw new AssertionError(rule + " over " + section + ".cpp: " + ex.getMessage(), ex);
        }
    }

    /** The number of "Non-compliant" markers in a source. */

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
    private static String messages(List<Finding> findings) {        StringBuilder sb = new StringBuilder();
        for (Finding finding : findings) {
            sb.append('[').append(finding.message()).append("] ");
        }
        return sb.toString().trim();
    }
}
