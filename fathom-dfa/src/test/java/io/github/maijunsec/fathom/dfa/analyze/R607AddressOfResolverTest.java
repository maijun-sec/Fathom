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
package io.github.maijunsec.fathom.dfa.analyze;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.analyze.pointer.AddressOfResolver;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintedScalarChecker;

/**
 * R607 — downstream consumption of the structured address-of.
 *
 * <p>R126 established the contract "an address-of argument tells the
 * taint engine which variable the call writes". R607 keeps that
 * contract but moves the <em>representation</em> from a string literal
 * ({@code "&data"}) to a typed {@link TacOperand.AddressOf}, and
 * concentrates the parsing in {@link AddressOfResolver}.</p>
 *
 * <p>The tests below pin three things:</p>
 * <ol>
 *   <li>the resolver answers "which variable does this pointer
 *       designate?" for the new form, for the legacy form, and
 *       through a cast wrapper;</li>
 *   <li>the end-to-end taint contract of R126 still holds — a taint
 *       source writing through {@code &data} taints {@code data};</li>
 *   <li>the name is recovered <em>exactly</em>: a variable whose name
 *       contains an underscore is no longer truncated at the first
 *       underscore.</li>
 * </ol>
 */
class R607AddressOfResolverTest {

    private static final String TAINTED_SCALAR_RULE_ID =
            io.github.maijunsec.fathom.dfa.checkers.taint.TaintedScalarChecker.RULE_ID;

    private static TacProgram build(String src) {
        return new TacBuilder().build(TacDemo.parse(src));
    }

    private static TacFunction findFn(TacProgram prog, String name) {
        for (TacFunction f : prog.functions()) {
            if (name.equals(f.name())) return f;
        }
        throw new AssertionError("function '" + name + "' not found");
    }

    @AfterEach
    void clearState() {
        TaintChecker.resetStaticSummaries();
    }

    // ------------------------------------------------------------ resolver --

    @Test
    void resolverReadsTheStructuredAddress() {
        TacProgram prog = build(
                "extern int fscanf(void *, const char *, ...);\n"
              + "void bad(void) { int data = 0; fscanf(0, \"%d\", &data); }\n");
        TacFunction fn = findFn(prog, "bad");
        Map<String, TacInstruction> producers = AddressOfResolver.producerMap(fn);

        TacOperand address = null;
        for (TacInstruction ins : fn.blocks().get(0).instructions()) {
            if (ins instanceof TacInstruction.Call c) {
                for (TacOperand arg : c.arguments()) {
                    if (io.github.maijunsec.fathom.tac.ir.TacAddresses.isAddressOf(arg)) {
                        address = arg;
                    }
                }
            }
        }
        assertNotNull(address, "expected an address-of argument");
        assertEquals("data", AddressOfResolver.designatedVariable(address, producers));
        assertEquals("data", AddressOfResolver.rootVariable(address, producers));
    }

    @Test
    void resolverFollowsACastWrapper() {
        // recv(0, (char *)&data, 4): the argument is a cast temp whose
        // source is the address. The resolver must walk the producer
        // chain, not just look at the leaf.
        TacProgram prog = build(
                "extern int recv(int, char *, int);\n"
              + "void bad(void) { int data = 0; recv(0, (char *)&data, 4); }\n");
        TacFunction fn = findFn(prog, "bad");
        Map<String, TacInstruction> producers = AddressOfResolver.producerMap(fn);
        assertFalse(producers.isEmpty(),
                "the cast temp must be in the producer map");

        TacOperand castArg = null;
        for (TacInstruction ins : fn.blocks().get(0).instructions()) {
            if (ins instanceof TacInstruction.Call c) {
                for (TacOperand arg : c.arguments()) {
                    if (arg instanceof TacOperand.TacVar) castArg = arg;
                }
            }
        }
        assertNotNull(castArg, "expected a cast-wrapped argument");
        assertEquals("data",
                AddressOfResolver.designatedVariable(castArg, producers));
    }

    @Test
    void resolverStillReadsTheLegacyStringForm() {
        Map<String, TacInstruction> producers = Map.of();
        TacOperand legacy = new TacOperand.TacConst("&data", null);
        assertEquals("data",
                AddressOfResolver.designatedVariable(legacy, producers));
        assertEquals("data",
                AddressOfResolver.rootVariable(legacy, producers));
    }

    @Test
    void resolverReturnsNullForNonAddresses() {
        Map<String, TacInstruction> producers = Map.of();
        assertNull(AddressOfResolver.designatedVariable(
                new TacOperand.TacConst("%d", null), producers));
        assertNull(AddressOfResolver.designatedVariable(
                new TacOperand.TacConst(42L, null), producers));
        assertNull(AddressOfResolver.designatedVariable(null, producers));
    }

    @Test
    void fieldAddressNamesTheFieldNotTheWholeStruct() {
        // &s.a designates the FIELD. Resolving it to the struct "s"
        // would taint every unrelated field of s with it.
        TacProgram prog = build(
                "struct S { int a; int b; };\n"
              + "extern void fill(int *);\n"
              + "void bad(struct S *s) { fill(&s->a); }\n");
        TacFunction fn = findFn(prog, "bad");
        Map<String, TacInstruction> producers = AddressOfResolver.producerMap(fn);

        TacOperand address = null;
        for (TacInstruction ins : fn.blocks().get(0).instructions()) {
            if (ins instanceof TacInstruction.Call c) {
                for (TacOperand arg : c.arguments()) {
                    if (io.github.maijunsec.fathom.tac.ir.TacAddresses.isAddressOf(arg)) {
                        address = arg;
                    }
                }
            }
        }
        assertNotNull(address);
        assertEquals("s.a",
                AddressOfResolver.designatedVariable(address, producers));
        assertEquals("s", AddressOfResolver.rootVariable(address, producers));
    }

    // --------------------------------------------------------- end to end --

    private static List<Finding> runTaintedScalar(String src) {
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(build(src), "test.c");
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.taintedScalarOnly(),
                reporter,
                new SymbolicInterpreter(),
                io.github.maijunsec.fathom.dfa.context.AnalysisConfig.builder().k(0).build());
        engine.run();
        return reporter.findings().stream()
                .filter(f -> TAINTED_SCALAR_RULE_ID.equals(f.ruleId()))
                .collect(Collectors.toList());
    }

    @Test
    void fscanfThroughAddressTaintsTheVariable() {
        String src = """
                extern int fscanf(void *, const char *, ...);
                extern void *stdin;
                void bad() {
                    unsigned int data;
                    data = 0;
                    int arr[10];
                    fscanf(stdin, "%u", &data);
                    arr[data] = 1;
                }
                int main() { bad(); return 0; }
                """;
        List<Finding> hits = runTaintedScalar(src);
        assertFalse(hits.isEmpty(),
                "expected a TAINTED_SCALAR finding for arr[data] after "
                        + "fscanf(&data); the address must still identify "
                        + "the variable the call writes. Got 0 findings.");
    }

    @Test
    void arrayElementAddressTaintsTheArray() {
        String src = """
                extern int recv(int, char *, int);
                void bad() {
                    int data[1];
                    int arr[10];
                    recv(0, (char *)&data[0], 4);
                    arr[data[0]] = 1;
                }
                int main() { bad(); return 0; }
                """;
        List<Finding> hits = runTaintedScalar(src);
        assertFalse(hits.isEmpty(),
                "expected a TAINTED_SCALAR finding after recv(&data[0]); "
                        + "an array element designates the array. "
                        + "Got 0 findings.");
    }

    @Test
    void variableNameIsNotTruncatedAtTheFirstUnderscore() {
        // The old collector truncated the name at the first '_' to strip
        // a hypothetical SSA suffix, which turned "my_data" into "my"
        // and lost the link between the taint source and the variable.
        String src = """
                extern int fscanf(void *, const char *, ...);
                extern void *stdin;
                void bad() {
                    unsigned int my_data;
                    my_data = 0;
                    int arr[10];
                    fscanf(stdin, "%u", &my_data);
                    arr[my_data] = 1;
                }
                int main() { bad(); return 0; }
                """;
        List<Finding> hits = runTaintedScalar(src);
        assertFalse(hits.isEmpty(),
                "expected a TAINTED_SCALAR finding for arr[my_data]; the "
                        + "variable name must be recovered exactly, not "
                        + "truncated at the first underscore. Got 0 findings.");
    }

    @Test
    void castWrappedAddressTaintsTheVariable() {
        String src = """
                extern int recv(int, char *, int);
                void bad() {
                    int data;
                    int arr[10];
                    recv(0, (char *)&data, 4);
                    arr[data] = 1;
                }
                int main() { bad(); return 0; }
                """;
        List<Finding> hits = runTaintedScalar(src);
        assertFalse(hits.isEmpty(),
                "expected a TAINTED_SCALAR finding for arr[data] after "
                        + "recv((char*)&data). Got 0 findings.");
    }
}
