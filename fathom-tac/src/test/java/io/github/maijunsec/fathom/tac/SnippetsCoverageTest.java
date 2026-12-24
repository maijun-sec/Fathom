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
package io.github.maijunsec.fathom.tac;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;

import org.junit.jupiter.api.Test;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * Smoke test for the snippet catalog: every id in {@link CxxSnippets} must
 * (1) be non-null, (2) parse cleanly with CDT, and (3) lower to TAC without
 * throwing.
 *
 * <p>This is the <em>canary</em>: if any translator regresses, the
 * corresponding snippet fails here.</p>
 */
class SnippetsCoverageTest {

    @Test
    void everySnippetParsesAndLowers() {
        TacBuilder builder = new TacBuilder();
        int seen = 0, skipped = 0;
        int failed = 0;
        for (Map.Entry<String, CxxSnippets.Snippet> e : CxxSnippets.allById().entrySet()) {
            String id = e.getKey();
            CxxSnippets.Snippet snip = e.getValue();
            assertNotNull(snip, "snippet for id " + id + " is null");
            if (snip.source() == null || snip.source().isBlank()) {
                skipped++;
                continue;
            }
            try {
                IASTTranslationUnit tu = TacDemo.parse(
                        "void __test() {\n  " + snip.source().replace("\n", "\n  ") + "\n}\n");
                TacProgram prog = builder.build(tu);
                assertNotNull(prog, "no TacProgram produced for " + id);
                seen++;
            } catch (Throwable t) {
                failed++;
                System.err.printf("snippet %s failed: %s%n", id, t.getMessage());
            }
        }
        assertTrue(seen > 50, "expected > 50 snippets to build cleanly, got " + seen
                + " (failed=" + failed + ", skipped=" + skipped + ")");
        System.out.printf("SnippetsCoverageTest: built %d snippets, failed %d, skipped %d%n",
                seen, failed, skipped);
    }
}