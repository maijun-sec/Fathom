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
package io.github.maijunsec.fathom.cdtast;

import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import org.eclipse.cdt.core.dom.ast.IASTProblem;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

/**
 * Driver for the AST node catalog. Glues together a curated set of small
 * C++ snippets (see {@link Snippets}), parses them with
 * {@link CdtParseUtil#parse(String)}, walks the AST via
 * {@link AstTreeDumper}, and finally prints:
 *
 * <ol>
 *   <li>the full source being parsed;</li>
 *   <li>any preprocessor- or node-level {@link IASTProblem};</li>
 *   <li>the catalog: AST node family &rarr; concrete class &rarr;
 *       snippet label that produced it.</li>
 * </ol>
 *
 * <p>Run from the parent build with
 * {@code mvn -pl cdt-ast-nodes-demo exec:java}, or launch via the
 * {@code -standalone} shaded jar.</p>
 */
public final class AstNodeDumper {

    private AstNodeDumper() {
    }

    public static void main(String[] args) throws Exception {
        AstSnippet.Indexed indexed = Snippets.buildAll();

        System.out.println("================= SOURCE =================");
        System.out.println(indexed.source);
        System.out.println("==========================================");

        IASTTranslationUnit tu = CdtParseUtil.parse(indexed.source);

        System.out.println("=== Parse diagnostics ===");
        int pre = 0, node = 0;
        for (IASTProblem p : tu.getPreprocessorProblems()) {
            System.out.printf("  [preproc] line=%d  %s%n", p.getSourceLineNumber(), p.getMessage());
            pre++;
        }
        // Node-level problems live inside the AST; we collect them via
        // the main walk (castProblem and friends) and report later.
        AstTreeDumper dumper = new AstTreeDumper(indexed.lines);
        dumper.walk(tu);
        dumper.walkExtras(tu);

        for (Map<String, Set<String>> byFamily : dumper.catalog().values()) {
            for (Map.Entry<String, Set<String>> e : byFamily.entrySet()) {
                if (e.getKey().endsWith("Problem")) {
                    for (String s : e.getValue()) {
                        System.out.printf("  [node] %s%n", s);
                        node++;
                    }
                }
            }
        }
        if (pre == 0 && node == 0) {
            System.out.println("  (none)");
        }

        printCatalog(dumper.catalog());

        // Also dump preprocessor statements in source order for visibility at the top of the file.
        System.out.println();
        System.out.println("=== Preprocessor statements (source order) ===");
        int idx = 0;
        for (org.eclipse.cdt.core.dom.ast.IASTPreprocessorStatement s : tu.getAllPreprocessorStatements()) {
            System.out.printf("  [%2d] %-40s %s%n",
                    idx++, s.getClass().getSimpleName(), s.getRawSignature().replace("\n", "\\n"));
        }
    }

    /** Pretty-print the family -> class -> snippets catalog. */
    private static void printCatalog(Map<String, Map<String, Set<String>>> catalog) {
        System.out.println();
        System.out.println("=== AST node catalog ===");
        // Sort family names for stable output, root goes first.
        java.util.List<String> families = new java.util.ArrayList<>(catalog.keySet());
        families.sort((a, b) -> {
            if ("<root>".equals(a)) return -1;
            if ("<root>".equals(b)) return  1;
            return a.compareTo(b);
        });
        for (String family : families) {
            System.out.println();
            System.out.println("# " + family);
            Map<String, Set<String>> byClass = new TreeMap<>(catalog.get(family));
            for (Map.Entry<String, Set<String>> e : byClass.entrySet()) {
                String cls = e.getKey();
                String snippets = new TreeSet<>(e.getValue()).toString();
                System.out.printf("    %-55s <- %s%n", cls, snippets);
            }
        }
    }
}
