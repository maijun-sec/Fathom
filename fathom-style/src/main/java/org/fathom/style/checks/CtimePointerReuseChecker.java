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
import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarationStatement;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpressionStatement;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializer;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import org.fathom.reporter.FindingReporter;
import org.fathom.style.AbstractStyleCheck;

/**
 * MISRA C++:2023 Rule 25.5.3 (Mandatory) — A pointer
 * returned by a static-buffer function (e.g.
 * {@code std::ctime}, {@code std::strerror},
 * {@code std::localeconv}, {@code std::setlocale}) shall
 * not be used after a subsequent call to the same
 * function family.
 *
 * <p>The canonical example is
 * {@code std::ctime} — the returned pointer references an
 * internal static buffer that is overwritten on every
 * call. Using a previously-returned pointer after another
 * call is undefined behaviour.</p>
 *
 * <h2>Algorithm</h2>
 *
 * <p>For every function body, walk the statements in
 * source order. Track the set of local variables that
 * currently hold a static-buffer pointer. When a
 * static-buffer call assigns into a variable, the
 * previous contents of that variable are invalidated.
 * When the same variable is later read (or, more
 * generally, any identifier that was once such a
 * variable is read), emit a finding on the read site
 * if the variable was invalidated.</p>
 *
 * <p>The check is conservative: it flags every read of a
 * variable that was at some point used as a static-buffer
 * target and has since been overwritten by another
 * static-buffer call, even if the read is in a dead
 * branch. False positives are expected to be rare; the
 * rule is mandatory, so they should be silenced by
 * suppression comments rather than ignored.</p>
 */
public final class CtimePointerReuseChecker extends AbstractStyleCheck {

    /** Function names that return a pointer to a
     *  static-buffer that is overwritten on each call.
     *  C++ standard library functions plus a few
     *  common POSIX/CRT analogues. */
    private static final Set<String> STATIC_BUFFER_FUNCTIONS = Set.of(
            "ctime", "asctime", "strerror", "localeconv",
            "setlocale", "tmpnam", "gets", "nl_langinfo");

    public CtimePointerReuseChecker() {
        super("ctime-pointer-reuse",
                "static-buffer pointer used after a subsequent call");
    }

    @Override
    protected void checkImpl(IASTTranslationUnit tu, FindingReporter reporter) {
        tu.accept(new ASTVisitor() {
            {
                shouldVisitDeclarations = true;
            }
            @Override
            public int visit(IASTDeclaration decl) {
                if (decl instanceof org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition fn) {
                    checkFunction(fn, reporter);
                }
                return super.visit(decl);
            }
        });
    }

    private void checkFunction(org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition fn,
                                FindingReporter reporter) {
        IASTStatement body = fn.getBody();
        if (!(body instanceof org.eclipse.cdt.core.dom.ast.IASTCompoundStatement)) {
            return;
        }
        IASTStatement[] stmts = ((org.eclipse.cdt.core.dom.ast.IASTCompoundStatement) body)
                .getStatements();
        // Map: variable name -> the static-buffer call
        // expression that last assigned it. A variable
        // is "stale" if there was a SUBSEQUENT
        // static-buffer call (either to the same
        // variable or to a different one — every
        // static-buffer call invalidates every prior
        // static-buffer pointer).
        Map<String, IASTNode> staticPtr = new HashMap<>();
        // Set of variables whose static-buffer pointer
        // has been invalidated by a subsequent call.
        Set<String> stale = new HashSet<>();
        for (IASTStatement s : stmts) {
            // Detect static-buffer call — either in a
            // statement form (x = ctime(...);) or in a
            // declaration initializer (T x = ctime(...);).
            StaticCallInfo sc = staticCall(s);
            if (sc == null) sc = staticDeclInit(s);
            if (sc != null) {
                // This new static-buffer call
                // invalidates every previously-stored
                // static-buffer pointer.
                stale.addAll(staticPtr.keySet());
                staticPtr.put(sc.target, sc.callNode);
                continue;
            }
            // Check for reads of stale static-buffer
            // targets. A fresh (not-yet-stale) target
            // is fine; a stale one is a violation.
            Set<String> reads = collectReads(s);
            for (String r : reads) {
                if (stale.contains(r)) {
                    flag(reporter, findFirstReadOf(s, r),
                            "use of pointer from '"
                                    + staticBufferName(staticPtr.get(r))
                                    + "' after a subsequent call");
                    // After flagging, remove from stale
                    // to avoid double-flagging the same
                    // variable in the same statement.
                    stale.remove(r);
                }
            }
        }
    }

    private static String staticBufferName(IASTNode n) {
        if (n instanceof IASTFunctionCallExpression call) {
            String s = calledNameFromCall(call);
            if (s != null) return s;
        }
        return "<unknown>";
    }

    /** If {@code stmt} is {@code x = std::ctime(...);},
     *  returns the target name and the call node.
     *  Otherwise null. */
    private static StaticCallInfo staticCall(IASTStatement stmt) {
        if (!(stmt instanceof IASTExpressionStatement es)) return null;
        IASTExpression e = es.getExpression();
        if (!(e instanceof IASTBinaryExpression be)) return null;
        if (be.getOperator() != IASTBinaryExpression.op_assign) return null;
        IASTExpression lhs = be.getOperand1();
        IASTExpression rhs = be.getOperand2();
        if (!(rhs instanceof IASTFunctionCallExpression call)) return null;
        String name = calledNameFromCall(call);
        if (name == null) return null;
        // Strip std:: / :: prefix.
        String key = name;
        int idx = key.lastIndexOf("::");
        if (idx >= 0) key = key.substring(idx + 2);
        if (!STATIC_BUFFER_FUNCTIONS.contains(key)) return null;
        String target = null;
        if (lhs instanceof IASTIdExpression lid) {
            IASTName n = lid.getName();
            if (n != null) target = n.getRawSignature();
        }
        if (target == null) return null;
        return new StaticCallInfo(target, call);
    }

    /** If {@code stmt} is a local declaration with an
     *  initializer that calls one of our static-buffer
     *  functions (e.g. {@code char* p1 = std::ctime(&t);}),
     *  returns the target variable and the call node.
     *  Otherwise null. */
    private static StaticCallInfo staticDeclInit(IASTStatement stmt) {
        IASTSimpleDeclaration sd = unwrapDecl(stmt);
        if (sd == null) return null;
        IASTDeclarator[] ds = sd.getDeclarators();
        if (ds == null || ds.length == 0) return null;
        IASTDeclarator d = ds[0];
        if (d == null) return null;
        IASTInitializer init = d.getInitializer();
        if (!(init instanceof IASTEqualsInitializer ei)) return null;
        org.eclipse.cdt.core.dom.ast.IASTInitializerClause rhs =
                ei.getInitializerClause();
        if (!(rhs instanceof IASTFunctionCallExpression call)) return null;
        String name = calledNameFromCall(call);
        if (name == null) return null;
        String key = name;
        int idx = key.lastIndexOf("::");
        if (idx >= 0) key = key.substring(idx + 2);
        if (!STATIC_BUFFER_FUNCTIONS.contains(key)) return null;
        IASTName varName = d.getName();
        if (varName == null) return null;
        return new StaticCallInfo(varName.getRawSignature(), call);
    }

    /** Unwrap a {@link IASTStatement} to the
     *  {@link IASTSimpleDeclaration} it represents
     *  (handling the C++ {@code CPPASTDeclarationStatement}
     *  wrapper). Returns null if the statement is not
     *  a local declaration. */
    private static IASTSimpleDeclaration unwrapDecl(IASTStatement stmt) {
        if (stmt instanceof IASTSimpleDeclaration sd) return sd;
        if (stmt instanceof IASTDeclarationStatement ds) {
            IASTDeclaration d = ds.getDeclaration();
            if (d instanceof IASTSimpleDeclaration sd) return sd;
        }
        return null;
    }

    /** Extract the function name from a call. Handles
     *  simple {@code f(...)} calls as well as qualified
     *  {@code std::f(...)} calls. */
    private static String calledNameFromCall(IASTFunctionCallExpression call) {
        IASTExpression fn = call.getFunctionNameExpression();
        if (fn instanceof IASTIdExpression id) {
            IASTName n = id.getName();
            if (n != null) {
                String sig = n.getRawSignature();
                if (sig != null && !sig.isEmpty()) return sig;
            }
        }
        return null;
    }

    private static Set<String> collectReads(IASTStatement stmt) {
        Set<String> reads = new HashSet<>();
        stmt.accept(new ASTVisitor() {
            {
                shouldVisitExpressions = true;
            }
            @Override
            public int visit(IASTExpression e) {
                if (e instanceof IASTIdExpression) {
                    IASTName n = ((IASTIdExpression) e).getName();
                    if (n != null) reads.add(n.getRawSignature());
                }
                if (e instanceof IASTBinaryExpression be
                        && be.getOperator() == IASTBinaryExpression.op_assign) {
                    // Skip the LHS of a top-level assignment.
                    IASTExpression rhs = be.getOperand2();
                    if (rhs != null) rhs.accept(this);
                    return PROCESS_SKIP;
                }
                return super.visit(e);
            }
        });
        return reads;
    }

    private static IASTNode findFirstReadOf(IASTStatement stmt, String name) {
        final IASTNode[] found = { null };
        stmt.accept(new ASTVisitor() {
            {
                shouldVisitExpressions = true;
            }
            @Override
            public int visit(IASTExpression e) {
                if (found[0] != null) return PROCESS_SKIP;
                if (e instanceof IASTIdExpression) {
                    IASTName n = ((IASTIdExpression) e).getName();
                    if (n != null && name.equals(n.getRawSignature())) {
                        found[0] = e;
                    }
                }
                return super.visit(e);
            }
        });
        return found[0] != null ? found[0] : stmt;
    }

    private static final class StaticCallInfo {
        final String target;
        final IASTNode callNode;
        StaticCallInfo(String target, IASTNode callNode) {
            this.target = target;
            this.callNode = callNode;
        }
    }
}
