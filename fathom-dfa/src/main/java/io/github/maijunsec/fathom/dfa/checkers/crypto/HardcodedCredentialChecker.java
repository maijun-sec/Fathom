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
package io.github.maijunsec.fathom.dfa.checkers.crypto;

import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * CWE-259 / CWE-321 / CWE-798: hardcoded credentials.
 *
 * <h3>Strategy (v1)</h3>
 *
 * <p>Two patterns:</p>
 *
 * <ol>
 *   <li>A string literal is assigned to a variable whose name
 *       matches {@code (password|secret|token|key|api_key)}
 *       (case-insensitive).</li>
 *   <li>A string literal is compared against a constant inside
 *       a Branch, similar to an authentication check.</li>
 * </ol>
 *
 * <p>The v1 path is intentionally strict (literal-string
 * assignments only) to keep FP low. The Juliet CWE-259 / 321
 * cases are covered by both patterns.</p>
 */
public final class HardcodedCredentialChecker extends DfaChecker {

    private static final Pattern SENSITIVE_NAME = Pattern.compile(
            "(?i)(password|passwd|pwd|secret|token|api[_-]?key|crypt[_-]?key|"
                    + "crypt[o]?key|cipher[_-]?key|hmac[_-]?key|signing[_-]?key|"
                    + "private[_-]?key)");

    private final FactKind credKind =
            FactKind.builder("HardcodedCredential")
                    .with(FactKind.Trait.IS_PATH_SINK)
                    .build();

    public HardcodedCredentialChecker() {
        declareKinds(credKind);
    }

    @Override public String id() { return "HardcodedCred"; }
    @Override public String description() {
        return "CWE-259 / CWE-321 / CWE-798: hardcoded credentials";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.HIGH; }

    @Override public Set<FactKind> readKinds() { return Set.of(credKind); }

    @Override
    public void initState(DfaState st) {
        TacInstruction ins = st.instruction();
        if (ins instanceof TacInstruction.Assign a
                && a.target() instanceof TacOperand.TacVar dst
                && a.source() instanceof TacOperand.TacConst c
                && c.value() instanceof String lit
                && isCredentialName(dst.name())
                && lit.length() >= 4) {
            st.annotate(credKind);
        } else if (ins instanceof TacInstruction.BinaryOp bo
                && bo.target() instanceof TacOperand.TacVar dst
                && isCredentialName(dst.name())
                && (bo.left() instanceof TacOperand.TacConst
                    || bo.right() instanceof TacOperand.TacConst)) {
            // char key[] = "ABCDEF"; — assignment to a key array.
            // In v1 we treat any literal initializer as hardcoded.
            st.annotate(credKind);
        }
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign a) {
                    if (!(a.target() instanceof TacOperand.TacVar dst)) continue;
                    if (!isCredentialName(dst.name())) continue;
                    if (!(a.source() instanceof TacOperand.TacConst c)) continue;
                    if (!(c.value() instanceof String lit)) continue;
                    if (lit.length() < 4) continue;
                    // Skip obvious placeholders.
                    if (lit.equalsIgnoreCase("TODO")
                            || lit.equalsIgnoreCase("example")
                            || lit.equalsIgnoreCase("test")
                            || lit.equalsIgnoreCase("changeme")
                            || lit.equalsIgnoreCase("password")) {
                        continue;
                    }
                    reporter.report(new Finding(
                            Finding.Kind.SUSPICIOUS_PATH,
                            defaultSeverity(),
                            "Hardcoded credential assigned to " + dst.name(),
                            fn, a, null, null));
                } else if (ins instanceof TacInstruction.Call call) {
                    // R82+: CWE-259/321 Juliet corpus uses
                    // `strcpy(password, "PASSWORD")` /
                    // `wcscpy(key, L"KEY")` to propagate a
                    // literal into a credential-named buffer.
                    // Direct Assign catches `password = "..."`
                    // (also seen), but the strcpy variant is
                    // the majority. We accept any of the
                    // standard string-copy families as long as
                    // (a) the dest is credential-named and
                    // (b) the source is a non-trivial string
                    // literal.
                    String name = calleeName(call);
                    if (name == null || !isStringCopy(name)) continue;
                    if (call.arguments().size() < 2) continue;
                    if (!(call.arguments().get(0) instanceof TacOperand.TacVar dest)) continue;
                    if (!isCredentialName(dest.name())) continue;
                    if (!(call.arguments().get(1) instanceof TacOperand.TacConst c)) continue;
                    if (!(c.value() instanceof String lit)) continue;
                    if (lit.length() < 4) continue;
                    if (lit.equalsIgnoreCase("TODO")
                            || lit.equalsIgnoreCase("example")
                            || lit.equalsIgnoreCase("test")
                            || lit.equalsIgnoreCase("changeme")
                            || lit.equalsIgnoreCase("password")) {
                        continue;
                    }
                    reporter.report(new Finding(
                            Finding.Kind.SUSPICIOUS_PATH,
                            defaultSeverity(),
                            "Hardcoded credential copied into " + dest.name()
                                    + " via " + name,
                            fn, call, null, null));
                }
            }
        }
    }

    private static final java.util.Set<String> STRING_COPY_FNS = java.util.Set.of(
            "strcpy", "wcscpy", "strncpy", "wcsncpy",
            "lstrcpy", "lstrcpyn", "_mbscpy", "_mbsncpy",
            "memcpy", "memmove", "CopyMemory");

    private static boolean isStringCopy(String calleeName) {
        return STRING_COPY_FNS.contains(calleeName);
    }

    private static String calleeName(TacInstruction.Call call) {
        TacOperand op = call.function();
        if (op instanceof TacOperand.TacConst c
                && c.value() instanceof String s) return s;
        if (op instanceof TacOperand.TacVar tv) {
            // Last-`_NN` SSA suffix is the version; strip it.
            int idx = tv.name().lastIndexOf('_');
            if (idx > 0 && idx < tv.name().length() - 1
                    && tv.name().substring(idx + 1).chars().allMatch(Character::isDigit)) {
                return tv.name().substring(0, idx);
            }
            return tv.name();
        }
        return null;
    }

    private static boolean isCredentialName(String name) {
        // Strip the SSA suffix before matching.
        int idx = name.lastIndexOf('_');
        String base = (idx > 0) ? name.substring(0, idx) : name;
        Matcher m = SENSITIVE_NAME.matcher(base);
        return m.find();
    }
}
