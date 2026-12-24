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
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.util.List;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R269: a dead incoming edge must not kill the paths behind a merge.
 *
 * <p>The reverse taint walker collects the branch conditions that have
 * to hold between a source and a sink. It walks the CFG backwards
 * from the sink and, for every edge it crosses, asks whether the
 * branch condition allows that direction.</p>
 *
 * <p>A merge block has more than one predecessor, and only some of
 * them can be taken. The Juliet "flow variant" shape
 * {@code if (1) { source } sink();} produces exactly that: the entry
 * block ends with a branch whose condition is the literal {@code 1},
 * so the edge into the merge through the <em>false</em> side is dead,
 * while the edge through the <em>true</em> side is the one control
 * flow takes.</p>
 *
 * <p>The walker used to treat one dead edge as fatal and abandon the
 * whole search, which dropped every real path behind the merge: the
 * Juliet CWE-134 and CWE-78 {@code if (1) / if (0)} flow variants
 * lost 180 and 300 true positives that way. A dead edge is now
 * skipped; the walk reports no path only when <em>no</em> route
 * reaches the source.</p>
 */
class R269ReverseTaintMergeEdgeTest {

    /** Source: only the callee name matters to the walker. */
    private static final String DECLS =
            "extern int recv(int, char *, int);\n" +
            "extern void sink(char *);\n";

    private static TacFunction buildFunction(String body) {
        IASTTranslationUnit tu = TacDemo.parse(DECLS + body);
        TacProgram prog = new TacBuilder().build(tu);
        assertEquals(1, prog.functions().size(),
                "expected exactly one function, got: "
                        + prog.functions().stream()
                                .map(TacFunction::name).toList());
        return prog.functions().get(0);
    }

    private static TacInstruction.Call findCall(TacFunction fn, String callee) {
        java.util.List<String> seen = new java.util.ArrayList<>();
        for (var block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c) {
                    String name = calleeName(c);
                    if (name != null) seen.add(name);
                    if (callee.equals(name)) return c;
                }
            }
        }
        throw new AssertionError(
                "expected to find call '" + callee + "', but function "
                        + fn.name() + " contains: " + seen);
    }

    private static String calleeName(TacInstruction.Call c) {
        TacOperand op = c.function();
        if (op instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) {
            return s.startsWith("_") ? s.substring(1) : s;
        }
        if (op instanceof TacOperand.TacVar tv) {
            String n = tv.name();
            int idx = n.lastIndexOf('_');
            if (idx > 0) {
                String tail = n.substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    return n.substring(0, idx);
                }
            }
            return n;
        }
        return null;
    }

    /**
     * The source sits in the live arm of {@code if (1)} and the sink
     * behind the merge. The merge is entered from the entry block
     * through the dead side of the literal branch as well, and that
     * dead edge must not hide the live route.
     */
    @Test
    void sourceBehindMergeWithDeadIncomingEdgeIsFound() {
        TacFunction fn = buildFunction("""
                void f() {
                    char buf[16];
                    if (1) {
                        recv(0, buf, 16);
                    }
                    sink(buf);
                }
                """);
        TacInstruction.Call sink = findCall(fn, "sink");
        assertNotNull(sink);

        List<ReverseTaintWalker.ReversePath> paths = ReverseTaintWalker.walk(
                fn, sink, 0, Set.of("recv"));
        assertEquals(1, paths.size(),
                "expected the path behind the merge to survive the dead "
                        + "incoming edge, got: " + paths);
        assertEquals("recv", paths.get(0).sourceName());
    }

    /**
     * The sink is inside the live arm of a literal-true branch: the
     * route to the source is taken, so the path must be reported.
     */
    @Test
    void sinkInsideLiveArmOfLiteralBranchIsFound() {
        TacFunction fn = buildFunction("""
                void f() {
                    char buf[16];
                    recv(0, buf, 16);
                    if (1) {
                        sink(buf);
                    }
                }
                """);
        TacInstruction.Call sink = findCall(fn, "sink");
        assertNotNull(sink);

        List<ReverseTaintWalker.ReversePath> paths = ReverseTaintWalker.walk(
                fn, sink, 0, Set.of("recv"));
        assertEquals(1, paths.size(),
                "expected one feasible path, got: " + paths);
        assertEquals("recv", paths.get(0).sourceName());
    }

    /**
     * The sink is inside the dead arm of a literal-false branch: no
     * route reaches it, so no path may be reported. This is the case
     * the dead-edge handling exists for - it must still be dropped.
     */
    @Test
    void sinkInsideDeadArmIsStillDropped() {
        TacFunction fn = buildFunction("""
                void f() {
                    char buf[16];
                    recv(0, buf, 16);
                    if (1 == 0) {
                        sink(buf);
                    }
                }
                """);
        TacInstruction.Call sink = findCall(fn, "sink");
        assertNotNull(sink);

        List<ReverseTaintWalker.ReversePath> paths = ReverseTaintWalker.walk(
                fn, sink, 0, Set.of("recv"));
        assertEquals(0, paths.size(),
                "expected no paths (1 == 0 never holds), got: " + paths);
    }
}
