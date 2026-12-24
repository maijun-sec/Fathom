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
package io.github.maijunsec.fathom.dfa.suppress;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * A configurable "do not report this finding" rule. At runtime it is
 * matched against the candidate finding's {@code (checker-id,
 * function-name)} pair; on a hit, the finding is silently dropped
 * before it reaches the reporter.
 *
 * <p>Suppression rules are intentionally generic: they are neither
 * bound to "Juliet family 65" nor to "OpenSSL tests". The match key
 * is the checker's stable {@code id()} string plus a function-name
 * regex. Test corpora that need to suppress cross-TU sink helper
 * false positives (Juliet, OSS-Fuzz harness, vendor unit tests, ...)
 * can register their own rules; the engine itself never hard-codes
 * any "goodSink" literal.</p>
 *
 * <p>Suppression is the last precision filter, not a soundness
 * guarantee: the same mechanism silences both true bugs and false
 * positives. Production SAST deployments should keep the suppression
 * list as small as possible and route it through a strict review
 * process.</p>
 */
public final class SuppressionRule {

    private final String checkerId;
    private final Pattern functionNamePattern;
    private final String reason;

    public SuppressionRule(String checkerId, String functionNameRegex, String reason) {
        this.checkerId = Objects.requireNonNull(checkerId, "checkerId");
        Objects.requireNonNull(functionNameRegex, "functionNameRegex");
        this.functionNamePattern = Pattern.compile(functionNameRegex);
        this.reason = reason == null ? "" : reason;
    }

    /**
     * Convenience constructor: build from a glob-style fragment
     * (no regex metacharacters).
     */
    public static SuppressionRule glob(String checkerId, String functionNameFragment, String reason) {
        String regex = functionNameFragment.replace(".", "\\.").replace("*", ".*");
        return new SuppressionRule(checkerId, regex, reason);
    }

    public String checkerId() { return checkerId; }
    public Pattern functionNamePattern() { return functionNamePattern; }
    public String reason() { return reason; }

    /**
     * Decide whether a finding from checker {@code id} at function
     * {@code fnName} is suppressed by this rule. Match conditions:
     * checkerId is equal, and the function name matches the regex.
     */
    public boolean matches(String id, String fnName) {
        if (!checkerId.equals(id)) return false;
        if (fnName == null) return false;
        return functionNamePattern.matcher(fnName).matches();
    }

    @Override public String toString() {
        return "SuppressionRule{checker=" + checkerId
                + " pattern=" + functionNamePattern.pattern()
                + " reason=" + reason + "}";
    }
}
