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

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import org.fathom.reporter.FindingReporter;
import org.fathom.style.AbstractStyleCheck;

/**
 * MISRA C++:2023 Rule 8.2.10 (Required) — Functions shall not
 * call themselves (no recursion).
 *
 * <p>Detects both direct recursion (a function calls itself
 * by name) and indirect recursion (a → b → a cycle
 * reachable through the function call graph).</p>
 *
 * <h2>Algorithm</h2>
 *
 * <ol>
 *   <li>Walk the translation unit and index every
 *       function definition by its name.</li>
 *   <li>For each defined function f, run a DFS over the
 *       "calls" relation starting from f. If f is
 *       re-encountered, f is recursive (directly or
 *       indirectly).</li>
 *   <li>For each recursive function, find the first call
 *       site in its body that participates in the cycle
 *       and emit a finding.</li>
 * </ol>
 *
 * <h2>Limitations</h2>
 *
 * <p>The call graph is built from statically-resolvable
 * names only. Calls through function pointers, virtual
 * dispatches, or template instantiations are ignored.</p>
 */
public final class NoRecursionChecker extends AbstractStyleCheck {

    public NoRecursionChecker() {
        super("no-recursion",
                "function calls itself (recursion)");
    }

    @Override
    protected void checkImpl(IASTTranslationUnit tu, FindingReporter reporter) {
        // 1. Index all function definitions by name.
        Map<String, IASTFunctionDefinition> definitions =
                new HashMap<>();
        tu.accept(new ASTVisitor() {
            {
                shouldVisitDeclarations = true;
            }
            @Override
            public int visit(org.eclipse.cdt.core.dom.ast.IASTDeclaration decl) {
                if (decl instanceof IASTFunctionDefinition fn) {
                    String name = functionName(fn);
                    if (name != null) {
                        definitions.putIfAbsent(name, fn);
                    }
                }
                return super.visit(decl);
            }
        });

        // 2. For each defined function, DFS through the
        //    call graph. If the start function is
        //    re-encountered, mark the start as
        //    recursive. After the DFS, we emit one
        //    finding per function in the cycle (for
        //    indirect cycles, the call to itself is in
        //    the body of the LAST function in the cycle,
        //    not the first; but every function in the
        //    cycle is recursive).
        Set<String> recursiveNames = new HashSet<>();
        for (Map.Entry<String, IASTFunctionDefinition> e
                : definitions.entrySet()) {
            String startName = e.getKey();
            Set<String> visited = new HashSet<>();
            Deque<String> stack = new ArrayDeque<>();
            stack.push(startName);
            visited.add(startName);
            // Track the full path of the DFS so we can
            // identify every function in the cycle.
            Deque<String> path = new ArrayDeque<>();
            path.push(startName);
            while (!stack.isEmpty()) {
                String cur = stack.pop();
                // Pop the path to match the stack
                // (note: this is a best-effort match
                // — the order of children iterated
                // doesn't always match LIFO).
                if (!path.isEmpty() && !path.peek().equals(cur)) {
                    while (!path.isEmpty() && !path.peek().equals(cur)) {
                        path.pop();
                    }
                }
                IASTFunctionDefinition curDef = definitions.get(cur);
                if (curDef == null) continue;
                for (String callee : collectCallees(curDef)) {
                    if (callee.equals(startName)) {
                        // The start function is recursive.
                        recursiveNames.add(startName);
                        // Also mark every function in
                        // the current path as recursive
                        // (they all participate in the
                        // cycle that returns to startName).
                        recursiveNames.addAll(path);
                        break;
                    }
                    if (visited.add(callee)) {
                        stack.push(callee);
                    }
                }
            }
        }

        // 3. Emit one finding per recursive function,
        //    on the first recursive call site in its
        //    body (or the function name if no direct
        //    call to itself exists, e.g. indirect cycle).
        for (String name : recursiveNames) {
            IASTFunctionDefinition fn = definitions.get(name);
            if (fn == null) continue;
            flagFirstRecursiveCallSite(fn, name, reporter);
        }
    }

    private static String functionName(IASTFunctionDefinition fn) {
        IASTDeclarator d = fn.getDeclarator();
        if (d instanceof IASTFunctionDeclarator fd) {
            IASTName n = fd.getName();
            if (n != null) {
                String s = n.getRawSignature();
                if (s != null && !s.isEmpty()) return s;
            }
        }
        if (d != null) {
            IASTName n = d.getName();
            if (n != null) {
                String s = n.getRawSignature();
                if (s != null && !s.isEmpty()) return s;
            }
        }
        return null;
    }

    /** Collect the set of function names that
     *  {@code fn} calls (statically resolvable, no function
     *  pointers, no virtual dispatch). */
    private static Set<String> collectCallees(IASTFunctionDefinition fn) {
        Set<String> callees = new HashSet<>();
        fn.getBody().accept(new ASTVisitor() {
            {
                shouldVisitExpressions = true;
            }
            @Override
            public int visit(IASTExpression expr) {
                if (expr instanceof IASTFunctionCallExpression call) {
                    String name = calleeName(call);
                    if (name != null) callees.add(name);
                }
                return super.visit(expr);
            }
        });
        return callees;
    }

    private static String calleeName(IASTFunctionCallExpression call) {
        var fnExpr = call.getFunctionNameExpression();
        if (fnExpr instanceof IASTIdExpression id) {
            IASTName n = id.getName();
            if (n != null) {
                String s = n.getRawSignature();
                if (s != null && !s.isEmpty()) return s;
            }
        }
        return null;
    }

    /** Find the first call site in {@code fn} that calls
     *  {@code fn} directly (self-recursion), or — if
     *  there is no direct self-call — fall back to
     *  flagging the function's name. Used for both
     *  direct and indirect recursion. */
    private void flagFirstRecursiveCallSite(IASTFunctionDefinition fn,
                                            String name,
                                            FindingReporter reporter) {
        final boolean[] found = { false };
        fn.getBody().accept(new ASTVisitor() {
            {
                shouldVisitExpressions = true;
            }
            @Override
            public int visit(IASTExpression expr) {
                if (found[0]) return PROCESS_SKIP;
                if (expr instanceof IASTFunctionCallExpression call) {
                    if (name.equals(calleeName(call))) {
                        flag(reporter, call,
                                "function '" + name
                                        + "' calls '" + name
                                        + "' recursively");
                        found[0] = true;
                    }
                }
                return super.visit(expr);
            }
        });
        if (!found[0]) {
            // No direct self-call — this is part of an
            // indirect cycle. Flag the function's name
            // (or body if no name) with a more
            // descriptive message.
            org.eclipse.cdt.core.dom.ast.IASTNode anchor =
                    fn.getDeclarator() != null
                            ? fn.getDeclarator().getName() : null;
            if (anchor == null) anchor = fn.getBody();
            if (anchor != null) {
                flag(reporter, anchor,
                        "function '" + name
                                + "' is part of a recursive call cycle");
            }
        }
    }
}
