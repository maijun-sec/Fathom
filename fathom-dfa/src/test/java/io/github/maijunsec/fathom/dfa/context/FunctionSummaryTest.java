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

import static org.junit.jupiter.api.Assertions.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class FunctionSummaryTest {

    @Test
    void emptySummaryHasNoRules() {
        FunctionSummary s = FunctionSummary.builder().build();
        assertTrue(s.rules().isEmpty());
    }

    @Test
    void returnFromParamBuildsOneRule() {
        FunctionSummary s = FunctionSummary.builder()
                .returnFromParam(0)
                .build();
        assertEquals(1, s.rules().size());
        FunctionSummary.Rule r = s.rules().get(0);
        assertEquals("return", r.output);
        assertEquals(List.of("param_0"), r.inputs);
        assertEquals("return-from-param", r.origin);
    }

    @Test
    void evaluateSimpleReturnFromParam() {
        FunctionSummary s = FunctionSummary.builder().returnFromParam(0).build();
        Map<String, Boolean> inputs = new HashMap<>();
        inputs.put("param_0", true);
        Map<String, Boolean> outputs = new HashMap<>();
        s.evaluate(inputs, outputs);
        assertEquals(Boolean.TRUE, outputs.get("return"));
    }

    @Test
    void evaluateDoesNotLeakWhenInputFalse() {
        FunctionSummary s = FunctionSummary.builder().returnFromParam(0).build();
        Map<String, Boolean> inputs = new HashMap<>();
        inputs.put("param_0", false);
        Map<String, Boolean> outputs = new HashMap<>();
        s.evaluate(inputs, outputs);
        // never set -> null
        assertNull(outputs.get("return"));
    }

    @Test
    void evaluateChainedCallReturn() {
        // scenario: foo() calls bar() calls baz()
        // summary: return <- baz_ret, baz_ret <- bar_ret, bar_ret <- param_0
        FunctionSummary s = FunctionSummary.builder()
                .returnFromCallReturn("baz")
                .addRule(List.of("bar_ret"), "baz_ret", "return-from-call")
                .addRule(List.of("param_0"), "bar_ret", "return-from-call")
                .build();
        Map<String, Boolean> inputs = new HashMap<>();
        inputs.put("param_0", true);
        Map<String, Boolean> outputs = new HashMap<>();
        s.evaluate(inputs, outputs);
        assertEquals(Boolean.TRUE, outputs.get("bar_ret"));
        assertEquals(Boolean.TRUE, outputs.get("baz_ret"));
        assertEquals(Boolean.TRUE, outputs.get("return"));
    }

    @Test
    void evaluateMultipleInputsAnyTrueTriggersOutput() {
        // return <- (param_0 OR param_1)
        FunctionSummary s = FunctionSummary.builder()
                .addRule(List.of("param_0", "param_1"), "return", "return-from-param")
                .build();
        Map<String, Boolean> inputs = new HashMap<>();
        inputs.put("param_0", false);
        inputs.put("param_1", true);
        Map<String, Boolean> outputs = new HashMap<>();
        s.evaluate(inputs, outputs);
        assertEquals(Boolean.TRUE, outputs.get("return"));
    }

    @Test
    void evaluateCycleTerminates() {
        // construct a cycle: a <- b, b <- a -- evaluate must terminate in finite steps
        FunctionSummary s = FunctionSummary.builder()
                .addRule(List.of("b"), "a", "cycle")
                .addRule(List.of("a"), "b", "cycle")
                .build();
        Map<String, Boolean> inputs = new HashMap<>();
        Map<String, Boolean> outputs = new HashMap<>();
        // must not loop forever; with all inputs false, outputs stay empty
        s.evaluate(inputs, outputs);
        assertNull(outputs.get("a"));
        assertNull(outputs.get("b"));
    }

    @Test
    void rulesWithOriginFiltersCorrectly() {
        FunctionSummary s = FunctionSummary.builder()
                .returnFromParam(0)
                .returnFromCallReturn("foo")
                .build();
        assertEquals(1, s.rulesWithOrigin("return-from-param").size());
        assertEquals(1, s.rulesWithOrigin("return-from-call").size());
        assertTrue(s.rulesWithOrigin("nonexistent").isEmpty());
    }
}
