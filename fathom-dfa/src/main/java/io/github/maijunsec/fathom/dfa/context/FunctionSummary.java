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
package io.github.maijunsec.fathom.dfa.context;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * R29: function summary -- describes "given param taint inputs, what
 * taint do the outputs have".
 *
 * <p>Three kinds of propagation rules are supported:
 * <ol>
 *   <li><b>return-from-param[i]</b>: the return value is tainted iff
 *       parameter i was tainted on entry. (Typical: identity / passthrough
 *       wrapper.)</li>
 *   <li><b>return-from-call[name]</b>: the return value is tainted iff a
 *       specific call inside the function returns tainted. Whether the
 *       call itself is tainted depends on (param taint).
 *       (Typical: calling another possibly-tainting helper.)</li>
 *   <li><b>param-from-call</b>: parameter j is tainted on exit iff a
 *       call's argument is tainted (used for inout parameters or for
 *       globals written back through a helper).</li>
 * </ol>
 *
 * <p>Every rule is a boolean expression (a set of "input variables") and
 * can be evaluated recursively. The evaluation algorithm is
 * {@link #evaluate(Map, Map)}: given each input var's taint state, return
 * each output var's taint state.
 *
 * <p>FunctionSummary is immutable. Use {@link Builder} to build one.
 */
public final class FunctionSummary {

    /** One propagation rule: output = OR(input1, input2, ..., inputN). */
    public static final class Rule {
        /** Sources of the rule -- the set of input variable names. */
        public final List<String> inputs;
        /** Sink of the rule -- a single output variable name. */
        public final String output;
        /** Origin annotation (used for diagnostics). */
        public final String origin;

        public Rule(List<String> inputs, String output, String origin) {
            this.inputs = List.copyOf(inputs);
            this.output = Objects.requireNonNull(output);
            this.origin = origin == null ? "" : origin;
        }

        @Override
        public String toString() {
            return output + " <- " + inputs + " (" + origin + ")";
        }
    }

    private final List<Rule> rules;
    /** Cache: origin -> list of rules, for lookup by scenario. */
    private final Map<String, List<Rule>> rulesByOrigin;

    private FunctionSummary(List<Rule> rules) {
        this.rules = List.copyOf(rules);
        Map<String, List<Rule>> byOrigin = new LinkedHashMap<>();
        for (Rule r : this.rules) {
            byOrigin.computeIfAbsent(r.origin, k -> new ArrayList<>()).add(r);
        }
        this.rulesByOrigin = Collections.unmodifiableMap(byOrigin);
    }

    public List<Rule> rules() { return rules; }

    public List<Rule> rulesWithOrigin(String origin) {
        return rulesByOrigin.getOrDefault(origin, List.of());
    }

    /**
     * Evaluate the summary: given input taint + parameter taint, derive
     * the output taint.
     *
     * <p>Semantics: each rule is {@code output <- OR(inputs)} -- if any
     * input is tainted, the output is marked tainted. Multiple inputs
     * encode "any of these candidate sources can taint the output"
     * (typical: a passthrough wrapper propagates taint from any of
     * several parameters to the return value).
     *
     * <p>Implementation: fixed-point iteration.
     * <ol>
     *   <li>Initialise every output var to false.</li>
     *   <li>Repeat: for every rule whose inputs have at least one true,
     *       set the output to true.</li>
     *   <li>Until no change.</li>
     * </ol>
     *
     * <p>A rule with an empty inputs list never fires (no source = no
     * taint).
     *
     * @param inputTaint   input variable names (may be
     *                     param_0 / param_1 / ... / call_xxx_ret) mapped
     *                     to their current taint state
     * @param outputLookup output variable name -> "is tainted" accumulator
     */
    public void evaluate(Map<String, Boolean> inputTaint,
                         Map<String, Boolean> outputLookup) {
        boolean changed = true;
        while (changed) {
            changed = false;
            for (Rule r : rules) {
                if (outputLookup.getOrDefault(r.output, Boolean.FALSE)) continue;
                // OR semantics: any input true triggers the output
                boolean any = false;
                for (String in : r.inputs) {
                    if (inputTaint.getOrDefault(in, Boolean.FALSE)
                            || outputLookup.getOrDefault(in, Boolean.FALSE)) {
                        any = true;
                        break;
                    }
                }
                if (any) {
                    outputLookup.put(r.output, Boolean.TRUE);
                    changed = true;
                }
            }
        }
    }

    @Override
    public String toString() {
        return "FunctionSummary{rules=" + rules.size() + "}";
    }

    public static Builder builder() { return new Builder(); }

    public static final class Builder {
        private final List<Rule> rules = new ArrayList<>();

        public Builder addRule(List<String> inputs, String output, String origin) {
            rules.add(new Rule(inputs, output, origin));
            return this;
        }

        public Builder returnFromParam(int paramIdx) {
            return addRule(List.of("param_" + paramIdx), "return", "return-from-param");
        }

        public Builder returnFromCallReturn(String callId) {
            return addRule(List.of(callId + "_ret"), "return", "return-from-call");
        }

        public FunctionSummary build() {
            return new FunctionSummary(rules);
        }
    }
}
