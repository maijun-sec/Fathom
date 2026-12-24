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
package io.github.maijunsec.fathom.style.checks;

import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "stdio-used".
 *
 * <p>Detects: a call to a C input/output routine - {@code printf},
 * {@code fprintf}, {@code scanf}, {@code fscanf}, {@code sprintf},
 * {@code snprintf}, {@code fopen}, {@code fclose}, {@code fgets},
 * {@code fputs}, {@code fread}, {@code fwrite}, {@code puts}, {@code gets} or
 * {@code perror}.</p>
 *
 * <p>Covered by MISRA C++:2023 rule 30.0.1 (Required): the C input/output
 * facilities shall not be used, because they do not carry the type of the
 * data they transfer and they do not report a failure the way the C++
 * streams do.</p>
 *
 * <p>The predicate is the callee's name, so a member function called
 * {@code printf} on some object of the program is not reported.</p>
 */
public final class StdioUsedChecker extends AbstractStyleCheck {

    /** The C input/output routines the rule reports. */
    private static final Set<String> STDIO = Set.of(
            "printf", "fprintf", "scanf", "fscanf", "sprintf", "snprintf",
            "fopen", "fclose", "fgets", "fputs", "fread", "fwrite",
            "puts", "gets", "perror");

    public StdioUsedChecker() {
        super("stdio-used", "C input/output routine used",
              REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        if (!LibraryRuleSupport.callsAny(call, STDIO)) return;
        flag(ctx, call, "C input/output routine used: "
                + LibraryRuleSupport.calleeSimpleName(call) + "()");
    }
}
