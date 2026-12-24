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

import java.util.List;
import java.util.Set;

/**
 * Public API surface for the bundled
 * {@code /misra-cpp-2023-standards.properties} file. The mapping
 * tells which CWE and which section of MISRA C++:2023 a rule
 * belongs to, bridging the rule file (which only describes "how it
 * fires") and the various standards that classify the rule.
 *
 * <p>This class is a thin facade on top of
 * {@link RuleStandardsRegistry} that pre-loads the bundled file. The
 * same mapping can also be loaded directly via
 * {@link RuleStandardsRegistry#loadFromResource(String)} if you need
 * to compose multiple mappings or override at runtime.</p>
 */
public final class MisraCpp2023Standards {

    /** Classpath resource holding the standards mapping. */
    public static final String RESOURCE = "/misra-cpp-2023-standards.properties";

    /** Bundled registry, lazily initialized. Exposed so other modules
     *  (e.g. the style / flow rule sets) can use the same singleton
     *  without going through the resource path each time. */
    public static final class Holder {
        public static final RuleStandardsRegistry INSTANCE =
                RuleStandardsRegistry.loadFromResource(RESOURCE);
        private Holder() {}
    }

    private MisraCpp2023Standards() {}

    /** Standards associated with {@code ruleId}, in declaration
     *  order. Returns an empty list when the rule has no mapping. */
    public static List<StandardRef> standardsFor(String ruleId) {
        return Holder.INSTANCE.standardsFor(ruleId);
    }

    /** Optional metadata for the rule. */
    public static java.util.Map<String, String> metadata(String ruleId) {
        return Holder.INSTANCE.metadata(ruleId);
    }

    /** All rule ids that have at least one standard. */
    public static Set<String> ruleIds() { return Holder.INSTANCE.ruleIds(); }

    /** Number of rules that have at least one standard. */
    public static int size() { return Holder.INSTANCE.size(); }

    /** Reverse lookup: all rules mapped to {@code ref}. */
    public static List<String> rulesFor(StandardRef ref) {
        return Holder.INSTANCE.rulesFor(ref);
    }
}
