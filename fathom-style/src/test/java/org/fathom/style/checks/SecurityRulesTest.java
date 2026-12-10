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
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

import org.junit.jupiter.api.Test;

import org.fathom.reporter.Finding;
import org.fathom.tac.ir.SourceLocation;

/**
 * Tests for the security rules.
 *
 * <p>Every rule gets a positive test - a snippet that must produce
 * exactly the expected number of findings - and a negative test - a
 * snippet that must produce none. The negative test is the one that
 * matters: it is what keeps a rule from degenerating into "report every
 * node of my type".</p>
 *
 * <p>The rules that a MISRA C++:2023 example file covers are checked
 * against that file as well: the number of findings must be the number
 * of non-compliant instances, and no finding may land on a line that the
 * file marks as compliant.</p>
 */
class SecurityRulesTest {

    /** The directory that holds the MISRA C++:2023 example files. */
    private static final Path EXAMPLES = Paths.get(
            "D:\\work\\workspace\\idea\\engine\\Fathom",
            "fathom-rules", "docs", "misra-cpp-2023", "testcases");

    private static String example(String section) throws IOException {
        return Files.readString(EXAMPLES.resolve(section + ".cpp"));
    }

    // ─────────────────────── hard-coded password ───────────────────────

    @Test
    void hardCodedPassword_flagsPasswordLiteral() {
        assertEquals(1, count(new HardCodedPasswordChecker(),
                "const char* password = \"hunter2\";"));
    }

    @Test
    void hardCodedPassword_silentOnPlaceholderAndOnOtherNames() {
        assertEquals(0, count(new HardCodedPasswordChecker(),
                "const char* password = \"changeme\";\nconst char* user = \"bob\";"));
    }

    // ─────────────────────── hard-coded crypto key ───────────────────────

    @Test
    void hardCodedCryptoKey_flagsKeyLiteral() {
        assertEquals(1, count(new HardCodedCryptoKeyChecker(),
                "const char* apiKey = \"0123456789abcdef\";"));
    }

    @Test
    void hardCodedCryptoKey_silentOnShortValueAndOnOtherNames() {
        assertEquals(0, count(new HardCodedCryptoKeyChecker(),
                "const char* apiKey = \"short\";\nconst char* label = \"0123456789abcdef\";"));
    }

    // ─────────────────────── plaintext password storage ───────────────────────

    @Test
    void plaintextPasswordStorage_flagsStoredPassword() {
        assertEquals(1, count(new PlaintextPasswordStorageChecker(),
                "void f() { const char* password = \"secret\"; save_password(password); }"));
    }

    @Test
    void plaintextPasswordStorage_silentWhenThePasswordIsOnlyCompared() {
        assertEquals(0, count(new PlaintextPasswordStorageChecker(),
                "void f() { const char* password = \"secret\"; compare_password(password); }"));
    }

    // ─────────────────────── weak crypto algorithm ───────────────────────

    @Test
    void weakCryptoAlgorithm_flagsBrokenAlgorithm() {
        // The call is written as an initialiser: "MD5(data);" on its own is
        // a declaration of MD5, not a call, because of the most vexing parse.
        assertEquals(1, count(new WeakCryptoAlgorithmChecker(),
                "void f() { unsigned char* digest = MD5(data); (void)digest; }"));
    }

    @Test
    void weakCryptoAlgorithm_silentOnSoundAlgorithm() {
        assertEquals(0, count(new WeakCryptoAlgorithmChecker(),
                "void f() { unsigned char* digest = SHA256(data); (void)digest; }"));
    }

    // ─────────────────────── reversible hash ───────────────────────

    @Test
    void reversibleHash_flagsHashedPassword() {
        assertEquals(1, count(new ReversibleHashChecker(),
                "void f() { std::string password_hash = MD5(input); }"));
    }

    @Test
    void reversibleHash_silentOnHashThatIsNotAPassword() {
        assertEquals(0, count(new ReversibleHashChecker(),
                "void f() { std::string checksum = MD5(input); }"));
    }

    // ─────────────────────── weak prng ───────────────────────

    @Test
    void weakPrng_flagsWeakGenerator() {
        assertEquals(1, count(new WeakPrngChecker(), "void f() { int r = rand(); (void)r; }"));
    }

    @Test
    void weakPrng_silentOnPlainValue() {
        assertEquals(0, count(new WeakPrngChecker(), "void f() { int r = 42; (void)r; }"));
    }

    // ─────────────────────── predictable seed ───────────────────────

    @Test
    void predictableSeed_flagsConstantSeed() {
        assertEquals(1, count(new PredictableSeedChecker(), "void f() { srand(42); }"));
    }

    @Test
    void predictableSeed_silentOnVariableSeed() {
        assertEquals(0, count(new PredictableSeedChecker(), "void f(int seed) { srand(seed); }"));
    }

    // ─────────────────────── information exposure in a comment ───────────────────────

    @Test
    void infoExposureComment_flagsCommentThatNamesASecret() {
        assertEquals(1, count(new InfoExposureCommentChecker(),
                "// the password is hunter2\nint x = 1;"));
    }

    @Test
    void infoExposureComment_silentOnOrdinaryComment() {
        assertEquals(0, count(new InfoExposureCommentChecker(),
                "// a plain comment\nint x = 1;"));
    }

    // ─────────────────────── information exposure through the environment ───────────────────────

    @Test
    void infoExposureEnvVar_flagsValueCopiedIntoProgramStorage() {
        assertEquals(1, count(new InfoExposureEnvVarChecker(),
                "void f() { char buf[64]; strcpy(buf, getenv(\"HOME\")); }"));
    }

    @Test
    void infoExposureEnvVar_silentWhenOnlyThePointerIsHeld() {
        assertEquals(0, count(new InfoExposureEnvVarChecker(),
                "void f() { const char* p = getenv(\"HOME\"); (void)p; }"));
    }

    @Test
    void infoExposureEnvVar_silentWhenOnlyTestedAgainstNull() {
        assertEquals(0, count(new InfoExposureEnvVarChecker(),
                "void f() { if (getenv(\"HOME\") != nullptr) { } }"));
    }

    // ─────────────────────── embedded malicious code ───────────────────────

    @Test
    void embeddedMaliciousCode_flagsCredentialComparison() {
        assertEquals(1, count(new EmbeddedMaliciousCodeChecker(),
                "void f(const char* user) { if (user == \"admin\") { } }"));
    }

    @Test
    void embeddedMaliciousCode_silentOnOrdinaryComparison() {
        assertEquals(0, count(new EmbeddedMaliciousCodeChecker(),
                "void f(const char* user) { if (user == \"alice\") { } }"));
    }

    // ─────────────────────── trapdoor ───────────────────────

    @Test
    void trapdoor_flagsMagicCondition() {
        assertEquals(1, count(new TrapdoorChecker(), "void f(int x) { if (x == 4711) { } }"));
    }

    @Test
    void trapdoor_silentOnOrdinaryCondition() {
        assertEquals(0, count(new TrapdoorChecker(), "void f(int x) { if (x == 10) { } }"));
    }

    // ─────────────────────── logic time bomb ───────────────────────

    @Test
    void logicTimeBomb_flagsTimeComparison() {
        assertEquals(1, count(new LogicTimeBombChecker(),
                "void f() { if (time(nullptr) == 1700000000) { } }"));
    }

    @Test
    void logicTimeBomb_silentOnPlainComparison() {
        assertEquals(0, count(new LogicTimeBombChecker(),
                "void f(int count) { if (count == 1700000000) { } }"));
    }

    // ─────────────────────── dangerous function ───────────────────────

    @Test
    void dangerousFunction_flagsDangerousCall() {
        assertEquals(1, count(new DangerousFunctionChecker(),
                "void f(char* d, const char* s) { strcpy(d, s); }"));
    }

    @Test
    void dangerousFunction_silentOnBoundedCopy() {
        assertEquals(0, count(new DangerousFunctionChecker(),
                "void f(char* d, const char* s) { strncpy(d, s, 4); }"));
    }

    // ─────────────────────── obsolete function ───────────────────────

    @Test
    void obsoleteFunction_flagsRemovedFunction() {
        assertEquals(1, count(new ObsoleteFunctionChecker(),
                "void f(std::vector<int32_t>& v) { std::random_shuffle(v.begin(), v.end()); }"));
    }

    @Test
    void obsoleteFunction_silentOnItsReplacement() {
        assertEquals(0, count(new ObsoleteFunctionChecker(),
                "void f(std::vector<int32_t>& v) { std::shuffle(v.begin(), v.end(), std::mt19937{42}); }"));
    }

    @Test
    void obsoleteFunction_matchesMisraExample() throws IOException {
        String src = example("4.1.2");
        List<Finding> findings = run(new ObsoleteFunctionChecker(), src);
        assertEquals(3, findings.size(),
                "the file holds three non-compliant instances: the auto_ptr, the "
                        + "random_shuffle call and the dynamic exception specification :: "
                        + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── format string ───────────────────────

    @Test
    void formatString_flagsVariableFormat() {
        assertEquals(1, count(new FormatStringChecker(),
                "void f(const char* fmt) { printf(fmt); }"));
    }

    @Test
    void formatString_silentOnLiteralFormat() {
        assertEquals(0, count(new FormatStringChecker(), "void f() { printf(\"%d\\n\", 1); }"));
    }

    // ─────────────────────── system command ───────────────────────

    @Test
    void systemCommand_flagsShellCall() {
        assertEquals(1, count(new SystemCommandChecker(), "void f() { system(\"ls\"); }"));
    }

    @Test
    void systemCommand_silentOnOrdinaryCall() {
        assertEquals(0, count(new SystemCommandChecker(), "void f() { std::cout << \"ls\"; }"));
    }

    @Test
    void systemCommand_matchesMisraExample() throws IOException {
        String src = example("21.2.3");
        List<Finding> findings = run(new SystemCommandChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant system() call :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── ldap injection ───────────────────────

    @Test
    void ldapInjection_flagsConcatenatedFilter() {
        assertEquals(1, count(new LdapInjectionChecker(),
                "void f(const char* u) { ldap_search(ld, dc, \"(uid=\" + u + \")\", 0, 0, 0, 0, 0, 0); }"));
    }

    @Test
    void ldapInjection_silentOnLiteralFilter() {
        assertEquals(0, count(new LdapInjectionChecker(),
                "void f() { ldap_search(ld, dc, \"(uid=admin)\", 0, 0, 0, 0, 0, 0); }"));
    }

    // ─────────────────────── absolute path ───────────────────────

    @Test
    void absolutePath_flagsRootedPath() {
        assertEquals(1, count(new AbsolutePathChecker(), "const char* p = \"/etc/passwd\";"));
    }

    @Test
    void absolutePath_silentOnRelativePath() {
        assertEquals(0, count(new AbsolutePathChecker(), "const char* p = \"etc/passwd\";"));
    }

    // ─────────────────────── relative path ───────────────────────

    @Test
    void relativePath_flagsPathBuiltFromAVariable() {
        assertEquals(1, count(new RelativePathChecker(),
                "void f(const char* name) { const char* p = \"/tmp/\" + name; (void)p; }"));
    }

    @Test
    void relativePath_silentOnOrdinarySum() {
        assertEquals(0, count(new RelativePathChecker(),
                "void f(int a) { int x = a + 1; (void)x; }"));
    }

    // ─────────────────────── uncontrolled search path ───────────────────────

    @Test
    void uncontrolledSearchPath_flagsBareProgramName() {
        assertEquals(1, count(new UncontrolledSearchPathChecker(),
                "void f() { system(\"ls\"); }"));
    }

    @Test
    void uncontrolledSearchPath_silentOnFullPath() {
        assertEquals(0, count(new UncontrolledSearchPathChecker(),
                "void f() { system(\"/bin/ls\"); }"));
    }

    // ─────────────────────── insecure temporary file ───────────────────────

    @Test
    void insecureTempFile_flagsInsecureTemporary() {
        assertEquals(1, count(new InsecureTempFileChecker(),
                "void f() { char* n = tmpnam(nullptr); (void)n; }"));
    }

    @Test
    void insecureTempFile_silentOnNamedFile() {
        assertEquals(0, count(new InsecureTempFileChecker(),
                "void f() { FILE* fp = fopen(\"a.txt\", \"r\"); (void)fp; }"));
    }

    // ─────────────────────── uninitialized variable ───────────────────────

    @Test
    void uninitializedVariable_flagsReadBeforeSet() {
        assertEquals(1, count(new UninitializedVariableChecker(),
                "int32_t f() { int32_t x; return x; }"));
    }

    @Test
    void uninitializedVariable_silentOnInitialisedVariable() {
        assertEquals(0, count(new UninitializedVariableChecker(),
                "int32_t f() { int32_t x = 0; return x; }"));
    }

    @Test
    void uninitializedVariable_matchesMisraExample() throws IOException {
        String src = example("11.6.2");
        List<Finding> findings = run(new UninitializedVariableChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant read before set :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── signed and unsigned mismatch ───────────────────────

    @Test
    void signedUnsignedMismatch_flagsMixedExpression() {
        assertEquals(1, count(new SignedUnsignedMismatchChecker(),
                "uint32_t f(int32_t a, uint32_t b) { return a + b; }"));
    }

    @Test
    void signedUnsignedMismatch_silentOnExplicitCast() {
        assertEquals(0, count(new SignedUnsignedMismatchChecker(),
                "uint32_t f(int32_t a, uint32_t b) { return static_cast<uint32_t>(a) + b; }"));
    }

    @Test
    void signedUnsignedMismatch_matchesMisraExample() throws IOException {
        String src = example("7.0.5");
        List<Finding> findings = run(new SignedUnsignedMismatchChecker(), src);
        assertEquals(2, findings.size(),
                "the file holds two non-compliant instances: the addition and the "
                        + "comparison :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── numeric truncation ───────────────────────

    @Test
    void numericTruncation_flagsFloatingIntoInteger() {
        assertEquals(1, count(new NumericTruncationChecker(),
                "void f() { double d = 3.14; int32_t i = d; (void)i; }"));
    }

    @Test
    void numericTruncation_silentOnExplicitCast() {
        assertEquals(0, count(new NumericTruncationChecker(),
                "void f() { double d = 3.14; int32_t i = static_cast<int32_t>(d); (void)i; }"));
    }

    @Test
    void numericTruncation_matchesMisraExample() throws IOException {
        String src = example("7.0.6");
        List<Finding> findings = run(new NumericTruncationChecker(), src);
        assertEquals(2, findings.size(),
                "the file holds two non-compliant instances: the floating to integer "
                        + "initialiser and the narrowing one :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── incorrect conversion ───────────────────────

    @Test
    void incorrectConversion_flagsImplicitFloatingToInteger() {
        assertEquals(1, count(new IncorrectConversionChecker(),
                "void f() { double d = 3.14; int32_t i = d; (void)i; }"));
    }

    @Test
    void incorrectConversion_silentOnExplicitCast() {
        assertEquals(0, count(new IncorrectConversionChecker(),
                "void f() { int32_t i = 7; int16_t s = static_cast<int16_t>(i); (void)s; }"));
    }

    @Test
    void incorrectConversion_matchesMisraExample() throws IOException {
        String src = example("7.0.6");
        List<Finding> findings = run(new IncorrectConversionChecker(), src);
        // The table lists two instances for 7.0.6, but the second one -
        // int32_t big assigned to an int16_t - is an integer to integer
        // narrowing, not a conversion between the two number systems. The
        // rule reports the one instance that is a floating and integer
        // conversion; numeric-truncation reports both.
        assertEquals(1, findings.size(),
                "the file holds two non-compliant instances, but only the floating "
                        + "to integer one is a conversion between the two number "
                        + "systems :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── pointer scaling ───────────────────────

    @Test
    void pointerScaling_flagsPointerArithmetic() {
        assertEquals(1, count(new PointerScalingChecker(),
                "int32_t* f(int32_t* p, int32_t n) { return p + n; }"));
    }

    @Test
    void pointerScaling_silentOnSubscript() {
        assertEquals(0, count(new PointerScalingChecker(),
                "int32_t f(int32_t arr[10], int32_t i) { return arr[i]; }"));
    }

    @Test
    void pointerScaling_matchesMisraExample() throws IOException {
        String src = example("8.7.1");
        List<Finding> findings = run(new PointerScalingChecker(), src);
        assertEquals(2, findings.size(),
                "the file holds two non-compliant instances: p + n and *(p + i) :: "
                        + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── pointer subtraction size ───────────────────────

    @Test
    void pointerSubtractionSize_flagsUnrelatedPointers() {
        assertEquals(1, count(new PointerSubtractionSizeChecker(),
                "int32_t f(int32_t* p, int32_t* q) { return p - q; }"));
    }

    @Test
    void pointerSubtractionSize_silentOnSameArray() {
        assertEquals(0, count(new PointerSubtractionSizeChecker(),
                "int32_t f(int32_t arr[10], int32_t i, int32_t j) { return &arr[i] - &arr[j]; }"));
    }

    @Test
    void pointerSubtractionSize_matchesMisraExample() throws IOException {
        String src = example("8.7.2");
        List<Finding> findings = run(new PointerSubtractionSizeChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant instance: p - q :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── mismatched management ───────────────────────

    @Test
    void mismatchedManagement_flagsRawPointerReturn() {
        assertEquals(1, count(new MismatchedManagementChecker(),
                "int32_t* f() { return new int32_t(2); }"));
    }

    @Test
    void mismatchedManagement_silentOnBalancedPairAndOnSmartPointer() {
        assertEquals(0, count(new MismatchedManagementChecker(),
                "void f() { int32_t* p = new int32_t(2); delete p; }\n"
                        + "std::unique_ptr<int32_t> g() { return std::make_unique<int32_t>(1); }"));
    }

    @Test
    void mismatchedManagement_matchesMisraExample() throws IOException {
        String src = example("21.6.2");
        List<Finding> findings = run(new MismatchedManagementChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant instance: the raw new that is "
                        + "returned :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── free not at start ───────────────────────

    @Test
    void freePointerNotAtStart_flagsOffsetRelease() {
        assertEquals(1, count(new FreePointerNotAtStartChecker(),
                "void f(int32_t* p) { free(p + 1); }"));
    }

    @Test
    void freePointerNotAtStart_silentOnPlainRelease() {
        assertEquals(0, count(new FreePointerNotAtStartChecker(),
                "void f(int32_t* p) { free(p); }"));
    }

    // ─────────────────────── fixed address assignment ───────────────────────

    @Test
    void fixedAddressAssignment_flagsHardCodedAddress() {
        assertEquals(1, count(new FixedAddressAssignmentChecker(),
                "void f() { int* p = (int*)0xdeadbeef; (void)p; }"));
    }

    @Test
    void fixedAddressAssignment_silentOnNullPointer() {
        assertEquals(0, count(new FixedAddressAssignmentChecker(),
                "void f() { int* p = nullptr; (void)p; }"));
    }

    // ─────────────────────── unverified password change ───────────────────────

    @Test
    void unverifiedPasswordChange_flagsChangeWithoutVerification() {
        assertEquals(1, count(new UnverifiedPasswordChangeChecker(),
                "void f(const char* np) { change_password(np); }"));
    }

    @Test
    void unverifiedPasswordChange_silentAfterAVerification() {
        assertEquals(0, count(new UnverifiedPasswordChangeChecker(),
                "void f(const char* np) { verify_password(); change_password(np); }"));
    }

    // ─────────────────────── missing crypto step ───────────────────────

    @Test
    void missingRequiredCryptoStep_flagsIncompleteSequence() {
        assertEquals(1, count(new MissingRequiredCryptoStepChecker(),
                "void f() { EVP_EncryptInit(ctx, type, key, iv); }"));
    }

    @Test
    void missingRequiredCryptoStep_silentOnCompleteSequence() {
        assertEquals(0, count(new MissingRequiredCryptoStepChecker(),
                "void f() { EVP_EncryptInit(ctx, type, key, iv);"
                        + " EVP_EncryptUpdate(ctx, out, &len, in, n); }"));
    }

    // ─────────────────────── least privilege violation ───────────────────────

    @Test
    void leastPrivilegeViolation_flagsPrivilegeThatIsNotGivenBack() {
        assertEquals(1, count(new LeastPrivilegeViolationChecker(), "void f() { setuid(0); }"));
    }

    @Test
    void leastPrivilegeViolation_silentWhenThePrivilegeIsRestored() {
        assertEquals(0, count(new LeastPrivilegeViolationChecker(),
                "void f() { setuid(0); setuid(1000); }"));
    }

    // ─────────────────────── improper access control ───────────────────────

    @Test
    void improperAccessControl_flagsPermissiveMode() {
        assertEquals(1, count(new ImproperAccessControlChecker(),
                "void f(const char* p) { chmod(p, 0777); }"));
    }

    @Test
    void improperAccessControl_silentOnRestrictiveMode() {
        assertEquals(0, count(new ImproperAccessControlChecker(),
                "void f(const char* p) { chmod(p, 0600); }"));
    }

    // ─────────────────────── public static field ───────────────────────

    @Test
    void publicStaticField_flagsMutableStaticMember() {
        assertEquals(1, count(new PublicStaticFieldChecker(),
                "struct S { public: static int counter; };"));
    }

    @Test
    void publicStaticField_silentOnFinalAndOnPrivateMembers() {
        assertEquals(0, count(new PublicStaticFieldChecker(),
                "struct S { public: static const int counter = 0; };\n"
                        + "class T { static int counter; };"));
    }

    // ─────────────────────── sensitive data not cleared ───────────────────────

    @Test
    void sensitiveDataNotCleared_flagsUnclearedRelease() {
        assertEquals(1, count(new SensitiveDataNotClearedChecker(),
                "void f(char* password) { free(password); }"));
    }

    @Test
    void sensitiveDataNotCleared_silentWhenTheBufferIsClearedFirst() {
        assertEquals(0, count(new SensitiveDataNotClearedChecker(),
                "void f(char* password) { memset(password, 0, 8); free(password); }"));
    }

    // ─────────────────────── improper cleanup ───────────────────────

    @Test
    void improperCleanup_flagsEarlyReturn() {
        assertEquals(1, count(new ImproperCleanupChecker(),
                "int f() { FILE* fp = fopen(\"a\", \"r\");"
                        + " if (fp == nullptr) { return -1; } fclose(fp); return 0; }"));
    }

    @Test
    void improperCleanup_silentWhenEveryPathReleases() {
        assertEquals(0, count(new ImproperCleanupChecker(),
                "int f() { FILE* fp = fopen(\"a\", \"r\");"
                        + " if (fp == nullptr) { fclose(fp); return -1; } fclose(fp); return 0; }"));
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
}
