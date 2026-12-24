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

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Process-wide {@link SuppressionRule} registry. Data-flow checkers
 * consult this registry at every sink-side decision: as soon as any
 * rule's {@code (checkerId, functionName)} predicate hits, the
 * candidate finding is silently dropped.
 *
 * <p>The registry supports runtime changes via
 * {@link #register(SuppressionRule)} and {@link #registerAll}, so
 * test runners, IDE plugins, and project-level config files can load
 * their own domain-specific suppressions without recompiling the
 * engine. The default instance is empty (suppresses nothing), which
 * is the most precise behaviour for production SAST scenarios.</p>
 *
 * <p>This class is thread-safe: the copy-on-write list makes the
 * hot-path read completely lock-free under the DFA engine's high
 * call rate. Rule-list mutations are expected to be infrequent.</p>
 */
public final class SuppressionRegistry {

    private static final SuppressionRegistry DEFAULT = new SuppressionRegistry();

    static {
        // Bootstrap on first access: load /suppressions.properties from
        // the classpath. This is the single, explicit entry point
        // through which the engine learns about external suppression
        // files; the engine itself hard-codes no corpus-specific rules.
        DEFAULT.registerAll(SuppressionConfig.loadFromResource());
    }

    private final List<SuppressionRule> rules = new CopyOnWriteArrayList<>();

    public static SuppressionRegistry defaults() {
        return DEFAULT;
    }

    public static SuppressionRegistry empty() {
        return new SuppressionRegistry();
    }

    public void register(SuppressionRule rule) {
        if (rule != null) rules.add(rule);
    }

    public void registerAll(Iterable<SuppressionRule> more) {
        if (more == null) return;
        for (SuppressionRule r : more) if (r != null) rules.add(r);
    }

    public void clear() {
        rules.clear();
    }

    public List<SuppressionRule> snapshot() {
        return new ArrayList<>(rules);
    }

    /**
     * Decide whether a candidate finding should be suppressed. Returns
     * at the first matching rule; the reason text of that rule is the
     * canonical answer.
     *
     * @return the matching rule, or null if none matches.
     */
    public SuppressionRule findMatch(String checkerId, String fnName) {
        for (SuppressionRule r : rules) {
            if (r.matches(checkerId, fnName)) return r;
        }
        return null;
    }

    /**
     * Convenience: {@code findMatch != null}. The checker's hot path
     * uses this for a boolean short-circuit.
     */
    public boolean isSuppressed(String checkerId, String fnName) {
        return findMatch(checkerId, fnName) != null;
    }

    /**
     * Bulk register, from a set of {@code (checkerId, functionNameRegex,
     * reason)} triples, e.g. as loaded by {@code SuppressionConfig} from
     * a properties file.
     */
    public void registerAllRules(Set<SuppressionRule> set) {
        if (set == null) return;
        rules.addAll(set);
    }
}
