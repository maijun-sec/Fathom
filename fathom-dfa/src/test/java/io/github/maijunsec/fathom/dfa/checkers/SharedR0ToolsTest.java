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
package io.github.maijunsec.fathom.dfa.checkers;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Set;

import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.analyze.SafeVarAnalysis;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;

/**
 * Unit tests for the R0 shared tools. Verifies that
 * {@link SinkFamilyRegistry} and {@link SafeVarAnalysis} are
 * wired correctly and that the {@code alloc} family covers the
 * same set the inlined NPD checker used to enumerate.
 */
class SharedR0ToolsTest {

    @Test
    void sinkFamilyRegistryDefaultsHasAlloc() {
        Set<String> alloc = SinkFamilyRegistry.defaults().family("alloc");
        assertNotNull(alloc);
        // The original v2.4 inlined set in NullPtrDereferenceChecker
        // listed: malloc, calloc, realloc, _aligned_malloc, strdup,
        // strndup, wcsdup, alloca, operator new. The properties
        // file should expose them all.
        assertTrue(alloc.contains("malloc"));
        assertTrue(alloc.contains("calloc"));
        assertTrue(alloc.contains("realloc"));
        assertTrue(alloc.contains("strdup"));
        assertTrue(alloc.contains("alloca"));
        assertTrue(alloc.contains("operator new"));
    }

    @Test
    void sinkFamilyRegistryDefaultsHasTaintFamilies() {
        Set<String> sources = SinkFamilyRegistry.defaults().family("taint.sources");
        Set<String> sinks = SinkFamilyRegistry.defaults().family("taint.sinks");
        assertNotNull(sources);
        assertNotNull(sinks);
        assertTrue(sources.contains("read"));
        assertTrue(sources.contains("scanf"));
        assertTrue(sinks.contains("system"));
        assertTrue(sinks.contains("printf"));
    }

    @Test
    void sinkFamilyRegistryDefaultsHasDangerousFunctions() {
        Set<String> d = SinkFamilyRegistry.defaults().family("dangerous.functions");
        assertNotNull(d);
        assertTrue(d.contains("gets"));
        assertTrue(d.contains("strcpy"));
        assertTrue(d.contains("sprintf"));
    }

    @Test
    void sinkFamilyRegistryRegisterAddsNewFamily() {
        SinkFamilyRegistry r = SinkFamilyRegistry.empty();
        r.register("test.custom", Set.of("foo", "bar"));
        assertEquals(2, r.family("test.custom").size());
        assertTrue(r.family("test.custom").contains("foo"));
    }

    @Test
    void sinkFamilyRegistryFamilyReturnsEmptyForUnknown() {
        assertEquals(0, SinkFamilyRegistry.defaults().family("does.not.exist").size());
    }

    @Test
    void safeVarAnalysisRecognisesNullCheckNe() {
        // Build a minimal function: `if (p != 0) { ... }` and check
        // that the `then` block's safe set holds the guarded value.
        String src = "void good(int* p) { if (p != 0) { *p = 1; } }\n";
        var prog = new io.github.maijunsec.fathom.tac.translate.TacBuilder()
                .build(io.github.maijunsec.fathom.tac.TacDemo.parse(src));
        var fn = prog.functions().get(0);
        var safe = SafeVarAnalysis.computeSafeByBlock(fn);
        assertNotNull(safe);
        // R326: the fact is about the VALUE the check compared, so the
        // entry is the versioned SSA name ("p_1"), not the bare base
        // name ("p").  A base-name key hands the fact to every later
        // binding of the same name - and a later binding is a value the
        // guard never saw.
        boolean anyBlock = safe.values().stream()
                .anyMatch(s -> s.stream().anyMatch(e -> isVersioned(e, "p")));
        assertTrue(anyBlock, "expected the then-block's safe set to hold 'p'");
        assertEquals(false, safe.values().stream().anyMatch(s -> s.contains("p")),
                "the safe set must not hold the bare base name 'p'");
    }

    @Test
    void safeVarAnalysisRejectsBitwiseAnd() {
        // `(p != 0) & (q == 0)` must NOT be treated as a null
        // guard, because `&` does not short-circuit. The then
        // block's safe set should not contain p.
        String src = "void bad(int* p, int q) {\n"
                   + "  if ((p != 0) & (q == 0)) { *p = 1; }\n"
                   + "}\n";
        var prog = new io.github.maijunsec.fathom.tac.translate.TacBuilder()
                .build(io.github.maijunsec.fathom.tac.TacDemo.parse(src));
        var fn = prog.functions().get(0);
        var safe = SafeVarAnalysis.computeSafeByBlock(fn);
        // The SafeVarAnalysis predicate recogniser only accepts
        // simple NE/EQ on a TacVar; the `&` binary lowers to
        // BinaryOp(BITAND), which doesn't match, so p should not
        // appear in any block's safe set.
        boolean anyBlock = safe.values().stream()
                .anyMatch(s -> s.contains("p")
                        || s.stream().anyMatch(e -> isVersioned(e, "p")));
        assertEquals(false, anyBlock,
                "bitwise & must not promote p to safe in the then branch");
    }

    /**
     * Whether {@code entry} is the versioned SSA name of {@code base}
     * ("p" -> "p_1", or "p_1@g3" when the var is globally numbered).
     */
    private static boolean isVersioned(String entry, String base) {
        return entry != null && entry.startsWith(base + "_");
    }

    @Test
    void safeVarAnalysisIsNullLiteralRecognisesZero() {
        io.github.maijunsec.fathom.tac.ir.TacOperand zero =
                new io.github.maijunsec.fathom.tac.ir.TacOperand.TacConst(0L, null);
        io.github.maijunsec.fathom.tac.ir.TacOperand one =
                new io.github.maijunsec.fathom.tac.ir.TacOperand.TacConst(1L, null);
        io.github.maijunsec.fathom.tac.ir.TacOperand str =
                new io.github.maijunsec.fathom.tac.ir.TacOperand.TacConst("foo", null);
        assertTrue(SafeVarAnalysis.isNullLiteral(zero));
        assertEquals(false, SafeVarAnalysis.isNullLiteral(one));
        assertEquals(false, SafeVarAnalysis.isNullLiteral(str));
    }
}
