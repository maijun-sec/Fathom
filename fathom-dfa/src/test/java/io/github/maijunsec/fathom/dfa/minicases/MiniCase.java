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
package io.github.maijunsec.fathom.dfa.minicases;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.context.AnalysisConfig;

/**
 * One small, hand-written case.
 *
 * <p>The corpus run was stopped on purpose. A hundred thousand files
 * tell you that something broke, not <em>where</em>. Every rule gets a
 * handful of snippets whose verdict is known by construction, so a
 * regression shows up as one red line with a name.</p>
 *
 * <p>A case is one or more translation units, one checker and one
 * expectation.  More than one unit is what a cross-file case needs: the
 * helper and the caller sit in different files, and the question the
 * case asks - does the analysis carry the fact across the file
 * boundary - can only be asked when both files are in the same
 * store.</p>
 *
 * <p>A case may also carry its own engine configuration, which is how
 * the context-sensitive shapes (k-CFA, the per-domain switches) are
 * asked about: the same snippet means different questions under
 * different configurations, and a suite that cannot tell the two apart
 * measures nothing.</p>
 *
 * @param id               the case name, unique inside the suite
 * @param rule             the rule the case belongs to
 * @param checker          the checker that has to judge the snippet
 * @param files            the translation units of the case
 * @param expectedFindings how many findings the snippet has to produce
 * @param messageContains  a fragment at least one finding's message has to
 *                         carry, or null when the message does not matter
 * @param expectedFunction the function at least one finding has to sit on,
 *                         or null when the function does not matter
 * @param verdict          how the case relates to what the rule intends
 * @param config           the engine configuration of the case
 * @param memberCallName   the TAC lowers a C++ member call with the
 *                         method name as the callee (the R88A-1 shape)
 *                         instead of keeping the member read
 */
public record MiniCase(
        String id,
        String rule,
        Class<? extends Checker> checker,
        List<MiniFile> files,
        int expectedFindings,
        String messageContains,
        String expectedFunction,
        Verdict verdict,
        AnalysisConfig config,
        boolean memberCallName) {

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
        if (files == null || files.isEmpty()) {
            throw new IllegalArgumentException("a case needs at least one file");
        }
        if (expectedFindings < 0) {
            throw new IllegalArgumentException(
                    "expectedFindings must be >= 0, got " + expectedFindings);
        }
        if (verdict == null) {
            throw new IllegalArgumentException("verdict must not be null");
        }
        files = List.copyOf(files);
        config = config == null ? AnalysisConfig.DEFAULT : config;
    }

    /** The source of the case's first file. */
    public String source() {
        return files.get(0).source();
    }

    /** How many translation units the case has. */
    public int fileCount() {
        return files.size();
    }

    /** A case that must produce no finding at all. */
    public static MiniCase quiet(String id, String rule,
                                 Class<? extends Checker> checker, String source) {
        return new MiniCase(id, rule, checker, List.of(new MiniFile("mini.c", source)),
                0, null, null, Verdict.AS_EXPECTED, null, false);
    }

    /** A case that must produce exactly one finding. */
    public static MiniCase one(String id, String rule,
                                Class<? extends Checker> checker, String source) {
        return new MiniCase(id, rule, checker, List.of(new MiniFile("mini.c", source)),
                1, null, null, Verdict.AS_EXPECTED, null, false);
    }

    /** A case that must produce exactly one finding with this text in it. */
    public static MiniCase one(String id, String rule,
                                Class<? extends Checker> checker, String source,
                                String messageContains) {
        return new MiniCase(id, rule, checker, List.of(new MiniFile("mini.c", source)),
                1, messageContains, null, Verdict.AS_EXPECTED, null, false);
    }

    /** A case that must produce exactly two findings. */
    public static MiniCase two(String id, String rule,
                                Class<? extends Checker> checker, String source,
                                String messageContains) {
        return new MiniCase(id, rule, checker, List.of(new MiniFile("mini.c", source)),
                2, messageContains, null, Verdict.AS_EXPECTED, null, false);
    }

    /**
     * A case the engine is silent on today although the rule has to
     * catch it. The assertion pins the silence; the day the rule starts
     * firing, this case goes red and says so.
     */
    public static MiniCase gap(String id, String rule,
                               Class<? extends Checker> checker, String source) {
        return new MiniCase(id, rule, checker, List.of(new MiniFile("mini.c", source)),
                0, null, null, Verdict.KNOWN_GAP, null, false);
    }

    /**
     * A case the engine fires on today although the rule must not touch
     * it. The assertion pins the false positive; the day it is gone,
     * this case goes red and says so.
     */
    public static MiniCase falsePositive(String id, String rule,
                                          Class<? extends Checker> checker,
                                          String source, int expectedFindings) {
        return new MiniCase(id, rule, checker, List.of(new MiniFile("mini.c", source)),
                expectedFindings, null, null, Verdict.KNOWN_FALSE_POSITIVE, null, false);
    }

    /**
     * A case with more than one translation unit, or with its own engine
     * configuration, or both.
     *
     * <p>The builder is here so that the combinatorial number of
     * factories does not have to be written out: a cross-file case with
     * a k-CFA configuration is one call, not a fourth factory.</p>
     */
    public static Builder builder(String id, String rule,
                                  Class<? extends Checker> checker) {
        return new Builder(id, rule, checker);
    }

    /** Assembles a case out of its parts. */
    public static final class Builder {
        private final String id;
        private final String rule;
        private final Class<? extends Checker> checker;
        private final List<MiniFile> files = new ArrayList<>();
        private int expectedFindings;
        private String messageContains;
        private String expectedFunction;
        private Verdict verdict = Verdict.AS_EXPECTED;
        private AnalysisConfig config;
        private boolean memberCallName;

        private Builder(String id, String rule, Class<? extends Checker> checker) {
            this.id = id;
            this.rule = rule;
            this.checker = checker;
        }

        /** Adds a translation unit under an explicit file name. */
        public Builder file(String name, String source) {
            files.add(new MiniFile(name, source));
            return this;
        }

        /** Adds a translation unit under an automatic file name. */
        public Builder source(String source) {
            return file(files.size() == 0 ? "mini.c" : "mini" + (files.size() + 1) + ".c",
                    source);
        }

        /** How many findings the case has to produce. */
        public Builder expect(int n) {
            this.expectedFindings = n;
            return this;
        }

        /** A fragment at least one finding's message has to carry. */
        public Builder message(String m) {
            this.messageContains = m;
            return this;
        }

        /**
         * The function at least one finding has to sit on.
         *
         * <p>The count alone cannot say <em>where</em> a finding landed,
         * and where it lands is the question a domain-sensitive case
         * asks: two callers of one helper, one of them wrong, and the
         * finding has to appear on the wrong one and nowhere else.</p>
         */
        public Builder function(String name) {
            this.expectedFunction = name;
            return this;
        }

        /** How the case relates to what the rule intends. */
        public Builder verdict(Verdict v) {
            this.verdict = v;
            return this;
        }

        /** The engine configuration of the case. */
        public Builder config(AnalysisConfig c) {
            this.config = c;
            return this;
        }

        /**
         * Lower the member calls of this case the R88A-1 way: the
         * method name is the callee and the object is the receiver,
         * and no member read survives.
         *
         * <p>The flag is per build, so a case with several translation
         * units has to set it before each one - which is what the
         * runner does.</p>
         */
        public Builder memberCallName() {
            this.memberCallName = true;
            return this;
        }

        public MiniCase build() {
            return new MiniCase(id, rule, checker, files, expectedFindings,
                    messageContains, expectedFunction, verdict, config, memberCallName);
        }
    }
}
