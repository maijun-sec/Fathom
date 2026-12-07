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
            package org.fathom.style.checks;

            import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.fathom.reporter.FindingReporter;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorStatement;

            /**
             * Content-derived rule id: "macro-function-side-effect".
             *
             * <p>Detects: #define of a function-like macro that has side effects.</p>
             *
             * <p>This is a stub implementation that emits a
             * finding for every preprocessor statement.
             * Production rules should narrow the check by
             * inspecting the statement kind (e.g. only
             * IASTPreprocessorIfStatement).</p>
             */
            public final class MacroFunctionSideEffectChecker extends org.fathom.style.AbstractStyleCheck {

                public MacroFunctionSideEffectChecker() {
                    super("macro-function-side-effect", "#define of a function-like macro that has side effects");
                }

                @Override
                protected void checkImpl(IASTTranslationUnit tu,
                                         FindingReporter reporter) {
                    for (IASTPreprocessorStatement pps : tu.getAllPreprocessorStatements()) {
    // TODO: tighten the condition for the specific rule.
    flag(reporter, pps, "#define of a function-like macro that has side effects");
}
    }
            }
