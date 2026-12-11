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
package org.fathom.dfa.minicases;

import org.fathom.dfa.analyze.Checker;

/**
 * One small, hand-written case.
 *
 * <p>The corpus run was stopped on purpose. A hundred thousand files
 * tell you that something broke, not <em>where</em>. Every rule gets a
 * handful of snippets whose verdict is known by construction, so a
 * regression shows up as one red line with a name.</p>
 *
 * @param id               the case name, unique inside the suite
 * @param rule             the rule the case belongs to
 * @param checker          the checker that has to judge the snippet
 * @param source           the snippet, parsed on its own
 * @param expectedFindings how many findings the snippet has to produce
 * @param messageContains  a fragment at least one finding's message has to
 *                         carry, or null when the message does not matter
 * @param verdict          how the case relates to what the rule intends
 */
public record MiniCase(
        String id,
        String rule,
        Class<? extends Checker> checker,
        String source,
        int expectedFindings,
        String messageContains,
        Verdict verdict) {

    /**
     * How a case's verdict relates to what the rule is meant to do.
     *
     * <p>The three states exist so that a gap cannot hide behind a green
     * suite. A case that is {@link #KNOWN_GAP} asserts the engine's
     * current silence; a case that is {@link #KNOWN_FALSE_POSITIVE}
     * asserts a finding the rule must not produce. Both are written down
     * as facts, and both are counted by the suite, so the count of
     * outstanding gaps is visible instead of implied.</p>
     */
    public enum Verdict {
        /** The engine's verdict is the one the rule intends. */
        AS_EXPECTED,
        /** The engine stays silent on a snippet the rule has to catch. */
        KNOWN_GAP,
        /** The engine fires on a snippet the rule must not touch. */
        KNOWN_FALSE_POSITIVE
    }

    public MiniCase {
        if (id == null || id.isEmpty()) {
            throw new IllegalArgumentException("id must not be empty");
        }
        if (rule == null || rule.isEmpty()) {
            throw new IllegalArgumentException("rule must not be empty");
        }
        if (checker == null) {
            throw new IllegalArgumentException("checker must not be null");
        }
        if (source == null || source.isEmpty()) {
            throw new IllegalArgumentException("source must not be empty");
        }
        if (expectedFindings < 0) {
            throw new IllegalArgumentException(
                    "expectedFindings must be >= 0, got " + expectedFindings);
        }
        if (verdict == null) {
            throw new IllegalArgumentException("verdict must not be null");
        }
    }

    /** A case that must produce no finding at all. */
    public static MiniCase quiet(String id, String rule,
                                 Class<? extends Checker> checker, String source) {
        return new MiniCase(id, rule, checker, source, 0, null, Verdict.AS_EXPECTED);
    }

    /** A case that must produce exactly one finding. */
    public static MiniCase one(String id, String rule,
                                Class<? extends Checker> checker, String source) {
        return new MiniCase(id, rule, checker, source, 1, null, Verdict.AS_EXPECTED);
    }

    /** A case that must produce exactly one finding with this text in it. */
    public static MiniCase one(String id, String rule,
                                Class<? extends Checker> checker, String source,
                                String messageContains) {
        return new MiniCase(id, rule, checker, source, 1, messageContains,
                Verdict.AS_EXPECTED);
    }

    /** A case that must produce exactly two findings. */
    public static MiniCase two(String id, String rule,
                                Class<? extends Checker> checker, String source,
                                String messageContains) {
        return new MiniCase(id, rule, checker, source, 2, messageContains,
                Verdict.AS_EXPECTED);
    }

    /**
     * A case the engine is silent on today although the rule has to
     * catch it. The assertion pins the silence; the day the rule starts
     * firing, this case goes red and says so.
     */
    public static MiniCase gap(String id, String rule,
                               Class<? extends Checker> checker, String source) {
        return new MiniCase(id, rule, checker, source, 0, null, Verdict.KNOWN_GAP);
    }

    /**
     * A case the engine fires on today although the rule must not touch
     * it. The assertion pins the false positive; the day it is gone,
     * this case goes red and says so.
     */
    public static MiniCase falsePositive(String id, String rule,
                                          Class<? extends Checker> checker,
                                          String source, int expectedFindings) {
        return new MiniCase(id, rule, checker, source, expectedFindings, null,
                Verdict.KNOWN_FALSE_POSITIVE);
    }
}
