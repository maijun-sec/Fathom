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
package io.github.maijunsec.fathom.clang;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.clang.sidecar.ClangPython;
import io.github.maijunsec.fathom.clang.sidecar.ClangRequest;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * R610 — cross-backend TAC parity gate.
 *
 * <p>The Clang backend is the <em>second</em> TAC generator, so it has to
 * produce the <em>same</em> IR as the Eclipse CDT backend for the same
 * source.  That matters because every downstream analysis (the OOB
 * checkers, the taint engine, the loop-bound rule) is written against
 * the CDT IR shape, and it is free to recognise a temporary by its
 * <em>name</em> — {@code TaintChecker} expands the base variables of a
 * {@code binop_*} temporary, {@code FreeNonHeapChecker} recognises a
 * pointer-arithmetic argument by the {@code binop} / {@code gep}
 * prefix.  A Clang-side {@code bin_*} temporary silently fails both
 * tests, and the taint flow out of a pointer expression is lost with no
 * error anywhere.</p>
 *
 * <p>So the gate compares the two backends instruction by instruction
 * over a fixture that covers the constructs whose lowering must agree.
 * A difference is a TAC-shape bug, not a style difference.</p>
 *
 * <p>Two normalisations are applied:</p>
 * <ul>
 *   <li>the SSA version suffix is stripped ({@code data_2} →
 *       {@code data}), because the two frontends number their SSA
 *       versions independently;</li>
 *   <li>the CDT backend parses C sources with the C++ parser, where
 *       {@code NULL} stays an unresolved identifier ({@code NULL_0}),
 *       while the Clang backend resolves it to the integer literal
 *       {@code 0}.  Both shapes are recognised as a null source by
 *       {@code NullSourceDetector}, so the comparison maps the CDT
 *       spelling onto the Clang one.</li>
 * </ul>
 */
class ClangBackendParityTest {

    /** Strip the SSA version suffix: {@code data_2} -> {@code data}. */
    private static final Pattern SSA =
            Pattern.compile("([A-Za-z_$][A-Za-z0-9_$]*)_\\d+");
    /** The CDT spelling of the null pointer constant. */
    private static final Pattern CDT_NULL = Pattern.compile("\\bNULL\\b");
    /**
     * The CDT backend records the {@code void} of a {@code (void)}
     * parameter list as a parameter, so its mangled name is
     * {@code f(void)}; the Clang backend does not, so its mangled name
     * is {@code f()}.  The Clang spelling is the one that matches its
     * own call sites (a call with no arguments mangles to {@code f()}),
     * so the cross-TU overload resolution works there; the CDT
     * spelling does not match its own call sites.  The difference is
     * normalised away here because it is a spelling difference, not a
     * lowering difference.
     */
    private static final Pattern CDT_VOID_PARAM =
            Pattern.compile("(mangled=[A-Za-z0-9_:]*)\\(void\\)");

    private static Path python;
    private static Path source;

    @BeforeAll
    static void setUp() throws Exception {
        python = ClangPython.discover();
        assumeTrue(python != null,
                "no Python interpreter with the libclang binding is installed");
        assumeTrue(ClangPython.hasLibclang(python),
                "the discovered Python has no clang.cindex module");
        source = extract();
    }

    private static Path extract() throws Exception {
        try (InputStream in = ClangBackendParityTest.class
                .getResourceAsStream("/io/github/maijunsec/fathom/clang/parity.c")) {
            assertNotNull(in, "parity.c is missing from the test resources");
            Path dir = Files.createTempDirectory("fathom-clang-parity-");
            dir.toFile().deleteOnExit();
            Path file = dir.resolve("parity.c");
            Files.copy(in, file);
            file.toFile().deleteOnExit();
            return file;
        }
    }

    // ------------------------------------------------------------- backends

    private static TacProgram cdt() throws Exception {
        String src = Files.readString(source);
        IASTTranslationUnit tu =
                io.github.maijunsec.fathom.tac.preprocess.MacroAugmentedParser.builder()
                        .withBuiltinDefaults()
                        .withObjectLikeFromSource(src)
                        .withFunctionLikeFromSource(src)
                        .build()
                        .parse(src);
        return new TacBuilder().build(tu);
    }

    private static TacProgram clang() throws Exception {
        try (ClangTACFrontend frontend = ClangTACFrontend.create(1)) {
            return frontend.build(new ClangRequest(
                    source.toAbsolutePath().toString(),
                    List.of("-std=c11"),
                    java.util.Map.of(),
                    List.of(),
                    "c"));
        }
    }

    // --------------------------------------------------------------- shape

    /** function name -> normalised instruction list. */
    private static Map<String, List<String>> shape(TacProgram program) {
        Map<String, List<String>> out = new LinkedHashMap<>();
        for (TacFunction fn : program.functions()) {
            List<String> ins = new ArrayList<>();
            for (var b : fn.blocks()) {
                for (TacInstruction i : b.instructions()) {
                    ins.add(normalise(i.toString()));
                }
            }
            out.put(fn.name(), ins);
        }
        return out;
    }

    private static String normalise(String text) {
        String s = SSA.matcher(text).replaceAll("$1");
        s = CDT_NULL.matcher(s).replaceAll("0");
        return CDT_VOID_PARAM.matcher(s).replaceAll("$1()");
    }

    // --------------------------------------------------------------- tests

    @Test
    void bothBackendsProduceTheSameFunctions() throws Exception {
        Map<String, List<String>> a = shape(cdt());
        Map<String, List<String>> b = shape(clang());
        assertFalse(a.isEmpty(), "the CDT backend produced no function");
        assertFalse(b.isEmpty(), "the Clang backend produced no function");
        assertEquals(new ArrayList<>(a.keySet()), new ArrayList<>(b.keySet()),
                "the two backends disagree on the set of lowered functions");
    }

    @Test
    void bothBackendsProduceTheSameInstructions() throws Exception {
        Map<String, List<String>> a = shape(cdt());
        Map<String, List<String>> b = shape(clang());
        for (Map.Entry<String, List<String>> e : a.entrySet()) {
            List<String> other = b.get(e.getKey());
            assertNotNull(other, "the Clang backend is missing " + e.getKey());
            assertEquals(e.getValue(), other,
                    "the two backends lower " + e.getKey() + " differently");
        }
    }

    @Test
    void constantsAreFoldedLikeTheCdtBackend() throws Exception {
        // `100 * 1` must become the literal 100 — when it does not, the
        // Clang backend hands the downstream checkers an opaque runtime
        // value where the CDT backend hands them a literal, and the two
        // backends then disagree about the very same source file.
        Map<String, List<String>> a = shape(cdt());
        Map<String, List<String>> b = shape(clang());
        List<String> cdtConstants = a.get("constants");
        List<String> clangConstants = b.get("constants");
        assertNotNull(cdtConstants);
        assertNotNull(clangConstants);
        assertEquals(cdtConstants, clangConstants,
                "the constant folding of the two backends differs");
        // `100 * 1`, `100 - 1`, `-5` and `7 / 2` must all be folded into
        // literals.  The additions of the *variables* (`n + m + k + q`)
        // legitimately stay runtime BinaryOps.
        for (String literal : new String[]{"n = 100", "m = 99", "k = -5", "q = 3"}) {
            assertTrue(clangConstants.contains(literal),
                    "the constant was not folded into the literal " + literal
                            + ":\n" + clangConstants);
        }
        assertFalse(clangConstants.stream().anyMatch(s -> s.contains("binop = 100")),
                "a constant expression was left as a runtime BinaryOp:\n"
                        + clangConstants);
    }

    @Test
    void theArithmeticTemporaryIsNamedLikeTheCdtBackend() throws Exception {        // The downstream checkers recognise a pointer-arithmetic
        // temporary by its name prefix, so the two backends must use
        // the same one.
        Map<String, List<String>> a = shape(cdt());
        Map<String, List<String>> b = shape(clang());
        assertTrue(a.get("not_constant").stream().anyMatch(s -> s.contains("binop")),
                "the CDT backend does not name its arithmetic temporary `binop`:\n"
                        + a.get("not_constant"));
        assertTrue(b.get("not_constant").stream().anyMatch(s -> s.contains("binop")),
                "the Clang backend does not name its arithmetic temporary `binop`:\n"
                        + b.get("not_constant"));
    }

    /**
     * R611: a goto must name a label that exists, and the block that
     * label opens must have a predecessor.
     *
     * <p>The target of a goto is a {@code LABEL_REF} child of the goto
     * statement; the statement cursor itself carries an empty spelling.
     * Reading the spelling produced a goto to a block that does not
     * exist, so the label's block ended up with no predecessor and
     * everything behind the label became unreachable in the TAC — no
     * error anywhere, just a silently different analysis.</p>
     *
     * <p>This assertion does not depend on the CDT backend being right:
     * it states the property directly.</p>
     */
    @Test
    void aGotoReachesALabelThatExists() throws Exception {
        TacProgram program = clang();
        TacFunction fn = program.function("jumpy");
        assertNotNull(fn, "the goto probe did not lower");
        boolean sawGoto = false;
        for (var block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Goto g) {
                    sawGoto = true;
                    assertNotEquals("?", g.target(),
                            "the goto does not name a label");
                    boolean exists = fn.blocks().stream()
                            .anyMatch(b -> b.label().equals(g.target()));
                    assertTrue(exists,
                            "the goto names a block that does not exist: " + g.target());
                }
            }
        }
        assertTrue(sawGoto, "the goto probe produced no goto at all");
        // The label's block must be reachable: a block with no
        // predecessor is dead code, and the code behind a label must
        // not be dead.
        boolean sawReachable = false;
        for (var block : fn.blocks()) {
            if (block.label().equals("sink")) {
                sawReachable = true;
                assertFalse(block.predecessors().isEmpty(),
                        "the label's block has no predecessor — the code"
                                + " behind the label is unreachable");
            }
        }
        assertTrue(sawReachable, "the label's block is missing");
    }

    /**
     * R610: a {@code switch} must be lowered with a real dispatch.  A
     * straight-line lowering of the switch body would emit every case's
     * code as one path &mdash; which duplicates the code and loses the
     * dispatch &mdash; and the Juliet "flow variant" files select their
     * bad / good variant through exactly such a switch.
     */
    @Test
    void aSwitchIsLoweredWithADispatch() throws Exception {
        Map<String, List<String>> a = shape(cdt());
        Map<String, List<String>> b = shape(clang());
        List<String> cdtSwitch = a.get("dispatch");
        List<String> clangSwitch = b.get("dispatch");
        assertNotNull(cdtSwitch);
        assertNotNull(clangSwitch);
        assertTrue(cdtSwitch.stream().anyMatch(s -> s.contains("switch")),
                "the CDT backend did not emit a switch dispatch:\n" + cdtSwitch);
        assertTrue(clangSwitch.stream().anyMatch(s -> s.contains("switch")),
                "the Clang backend did not emit a switch dispatch:\n" + clangSwitch);
        assertEquals(cdtSwitch, clangSwitch,
                "the two backends lower the switch differently");
    }
}
