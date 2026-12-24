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

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

/**
 * Bulk-loads {@link SuppressionRule}s from a Java {@code .properties} file.
 * Each non-comment line has the format:
 *
 * <pre>
 *   &lt;checkerId&gt;.&lt;functionNameRegex&gt; = &lt;reason&gt;
 * </pre>
 *
 * <p>{@code checkerId} is a literal match against {@code DfaChecker#id()};
 * {@code functionNameRegex} is a standard Java regex (e.g.
 * {@code .*_goodG2BSink$}) matched against {@code TacFunction#name()};
 * the right-hand side of the equals is free-text reason shown in the
 * test report.</p>
 *
 * <p>Example {@code suppressions.properties} (callers must place it on
 * the classpath):</p>
 *
 * <pre>
 *   # Juliet 65 family cross-TU sink helpers
 *   IntegerOverflow..*_goodG2BSink$ = Juliet 65 family helper
 *   IntegerOverflow..*_goodB2GSink$ = Juliet 65 family helper
 *   OutOfBounds..*_goodG2BSink$ = Juliet 65 family helper
 *   OutOfBounds..*_goodB2GSink$ = Juliet 65 family helper
 *   Taint..*_goodG2BSink$ = Juliet 65 family helper
 *   Taint..*_goodB2GSink$ = Juliet 65 family helper
 * </pre>
 *
 * <p>The dot between {@code checkerId} and {@code functionNameRegex} is
 * purely a separator; the regex is actually the substring after the
 * last dot in the key.
 */
public final class SuppressionConfig {

    private SuppressionConfig() {}

    /**
     * Load rules from the classpath resource
     * {@code /suppressions.properties}. Returns an empty list if the
     * file is missing or unreadable; the caller decides what an empty
     * set means (generally: register no suppressions).
     */
    public static List<SuppressionRule> loadFromResource() {
        return loadFromResource("/suppressions.properties");
    }

    public static List<SuppressionRule> loadFromResource(String resource) {
        List<SuppressionRule> out = new ArrayList<>();
        try (InputStream in = SuppressionConfig.class.getResourceAsStream(resource)) {
            if (in == null) return out;
            Properties p = new Properties();
            p.load(in);
            for (String key : p.stringPropertyNames()) {
                String trimmedKey = key.trim();
                if (trimmedKey.isEmpty() || trimmedKey.startsWith("#")) continue;
                int dot = trimmedKey.lastIndexOf('.');
                if (dot < 0 || dot == trimmedKey.length() - 1) continue;
                String checkerId = trimmedKey.substring(0, dot);
                String regex = trimmedKey.substring(dot + 1);
                String reason = p.getProperty(key, "").trim();
                out.add(new SuppressionRule(checkerId, regex, reason));
            }
        } catch (IOException e) {
            // IO failure is treated as an empty set -- the engine
            // degrades to "no suppressions".
        }
        return out;
    }
}
