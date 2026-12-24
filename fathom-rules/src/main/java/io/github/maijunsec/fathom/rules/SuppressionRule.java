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
package io.github.maijunsec.fathom.rules;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Configurable "do not report this finding" rule. The engine
 * consults the registry at every sink-side decision; a match
 * silently drops the finding before it reaches the reporter.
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

    public static SuppressionRule glob(String checkerId,
                                      String functionNameFragment,
                                      String reason) {
        String regex = functionNameFragment.replace(".", "\\.")
                .replace("*", ".*");
        return new SuppressionRule(checkerId, regex, reason);
    }

    public String checkerId() { return checkerId; }
    public Pattern functionNamePattern() { return functionNamePattern; }
    public String reason() { return reason; }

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
