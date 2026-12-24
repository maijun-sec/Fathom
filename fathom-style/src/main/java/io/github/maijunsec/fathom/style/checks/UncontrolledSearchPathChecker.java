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

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "uncontrolled-search-path".
 *
 * <p>Detects: a program started by name alone, so that the operating
 * system resolves the name through the search path.</p>
 *
 * <p>When a command is given as a bare name, the loader walks the
 * directories of the {@code PATH} variable and runs the first match. An
 * attacker who can write into one of those directories - a world-writable
 * temporary directory, a home directory, a network share that happens to be
 * on the path - decides which program runs. Naming the program with a path
 * removes the search from the equation.</p>
 *
 * <p>The predicate: the call is one of the shell and process-launcher
 * functions, and its command argument is a literal or an identifier that
 * contains neither {@code /} nor {@code \}.</p>
 */
public final class UncontrolledSearchPathChecker extends AbstractStyleCheck {

    /** The functions that start a program. */
    private static final Set<String> LAUNCHERS = Set.of(
            "system", "popen", "execl", "execlp", "execv", "execvp", "execve",
            "ShellExecuteA", "ShellExecuteW", "CreateProcess");

    public UncontrolledSearchPathChecker() {
        super("uncontrolled-search-path", "executable taken from an uncontrolled search path",
              REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        String name = calleeName(call);
        if (name.isEmpty()) return;
        if (!LAUNCHERS.contains(name)) return;
        List<IASTExpression> arguments = argumentsOf(call);
        if (arguments.isEmpty()) return;
        IASTExpression command = arguments.get(0);
        if (!isBareName(command)) return;
        flag(ctx, call, "executable taken from an uncontrolled search path: " + name);
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** The name a call is written with, without the qualifier. */
    private static String calleeName(IASTFunctionCallExpression call) {
        IASTExpression function = call.getFunctionNameExpression();
        if (function == null) return "";
        String raw = function.getRawSignature();
        if (raw == null) return "";
        raw = raw.trim();
        int scope = raw.lastIndexOf("::");
        return scope < 0 ? raw : raw.substring(scope + 2);
    }

    /** The expressions a call passes, in order. */
    private static List<IASTExpression> argumentsOf(IASTFunctionCallExpression call) {
        List<IASTExpression> out = new ArrayList<>();
        IASTInitializerClause[] clauses = call.getArguments();
        if (clauses == null) return out;
        for (IASTInitializerClause clause : clauses) {
            if (clause == null) continue;
            IASTExpression expression = expressionOf(clause);
            if (expression != null) out.add(expression);
        }
        return out;
    }

    /** The expression an initializer clause carries. */
    private static IASTExpression expressionOf(IASTInitializerClause clause) {
        if (clause instanceof org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer equals) {
            IASTInitializerClause inner = equals.getInitializerClause();
            return inner instanceof IASTExpression expression ? expression : null;
        }
        if (clause instanceof IASTExpression expression) return expression;
        return null;
    }

    /**
     * Whether the expression names a program without giving a path.
     *
     * <p>A string literal or an identifier counts when it holds neither a
     * forward nor a backward slash. An expression the rule cannot read -
     * a concatenation, a call - does not count: the rule stays silent
     * rather than guess.</p>
     */
    private static boolean isBareName(IASTExpression expression) {
        if (expression instanceof IASTLiteralExpression literal) {
            if (literal.getKind() != IASTLiteralExpression.lk_string_literal) return false;
            String text = literal.getRawSignature();
            if (text == null) return false;
            return !text.contains("/") && !text.contains("\\");
        }
        if (expression instanceof org.eclipse.cdt.core.dom.ast.IASTIdExpression id) {
            String raw = id.getName() == null ? null : id.getName().getRawSignature();
            if (raw == null) return false;
            return !raw.contains("/") && !raw.contains("\\");
        }
        return false;
    }
}
