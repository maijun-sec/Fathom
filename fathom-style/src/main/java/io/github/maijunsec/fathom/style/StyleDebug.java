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
package io.github.maijunsec.fathom.style;

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.reporter.FindingReporter;

/**
 * A scratch main that prints the shape of one translation unit and the
 * findings of a single rule.
 *
 * <p>It exists to look at the AST by hand while a rule is being written:
 * run it, read the node names, and change the rule until the findings are
 * the ones the standard asks for.</p>
 */
public class StyleDebug {
    public static void main(String[] args) {
        String src = """
                #include <stdlib.h>
                void good(void) {
                    char *p = (char *)malloc(10);
                    if (p == 0) return;
                    p[0] = 'x';
                }
                """;
        IASTTranslationUnit tu = io.github.maijunsec.fathom.tac.TacDemo.parse(src);

        // Walk to find the malloc declaration
        tu.accept(new ASTVisitor() {
            { shouldVisitDeclarations = true; shouldVisitStatements = true; }
            public int visit(IASTDeclaration decl) {
                System.out.println("DECL: " + decl.getClass().getSimpleName() + " : " + decl.getRawSignature());
                if (decl.getRawSignature().contains("malloc")) {
                    System.out.println("  contains malloc");
                }
                return PROCESS_CONTINUE;
            }
            public int visit(IASTStatement stmt) {
                System.out.println("STMT: " + stmt.getClass().getSimpleName() + " : " + stmt.getRawSignature());
                return PROCESS_CONTINUE;
            }
        });

        // Now run the checker
        FindingReporter rep = new FindingReporter();
        io.github.maijunsec.fathom.style.checks.UncheckedMallocChecker checker =
                new io.github.maijunsec.fathom.style.checks.UncheckedMallocChecker();
        checker.run(tu, rep);
        System.out.println("Findings: " + rep.size());
        for (var f : rep.findings()) System.out.println("  - " + f.message());
    }
}
