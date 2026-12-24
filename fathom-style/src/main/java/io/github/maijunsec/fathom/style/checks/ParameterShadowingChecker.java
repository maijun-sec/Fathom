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

import java.util.LinkedHashSet;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarationStatement;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "parameter-shadowing".
 *
 * <p>Detects: a declaration in an inner scope whose name is already used by
 * an enclosing scope - by a parameter of the enclosing function, by a
 * variable of an enclosing block, or by a variable with file scope.</p>
 *
 * <p>Covers MISRA C++:2023 rule 6.4.1 (Required): an inner scope shall not
 * hide a name of an outer scope.</p>
 *
 * <h2>Scope</h2>
 *
 * <p>The rule looks at one translation unit. A name that comes from an
 * included header is not visible here, so a local declaration that hides such
 * a name is not reported.</p>
 */
public final class ParameterShadowingChecker extends AbstractStyleCheck {

    /** The names of the variables declared at file scope. */
    private Set<String> fileScopeNames = Set.of();

    public ParameterShadowingChecker() {
        super("parameter-shadowing", "declaration hides a name of an enclosing scope",
                REQUIRED, IASTSimpleDeclaration.class, IASTFunctionDefinition.class);
    }

    @Override
    public void init(StyleContext ctx) {
        Set<String> names = new LinkedHashSet<>();
        for (IASTNode child : ctx.unit().getChildren()) {
            if (child instanceof IASTSimpleDeclaration sd) {
                collectVariableNames(sd, names);
            }
        }
        fileScopeNames = names;
    }

    @Override
    public void finish(StyleContext ctx) {
        fileScopeNames = Set.of();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTSimpleDeclaration sd) {
            visitDeclaration(sd, ctx);
            return;
        }
        if (node instanceof IASTFunctionDefinition fn) {
            visitDefinition(fn, ctx);
        }
    }

    /** A local declaration that hides a name of an enclosing scope. */
    private void visitDeclaration(IASTSimpleDeclaration sd, StyleContext ctx) {
        if (StyleContext.enclosingFunction(sd) == null) return;   // file scope
        Set<String> declared = new LinkedHashSet<>();
        collectVariableNames(sd, declared);
        if (declared.isEmpty()) return;
        Set<String> outer = enclosingNames(sd);
        for (String name : declared) {
            if (outer.contains(name)) {
                flag(ctx, sd, "declaration of '" + name
                        + "' hides a name of an enclosing scope");
                return;
            }
        }
    }

    /** A parameter that hides the name of a file scope variable. */
    private void visitDefinition(IASTFunctionDefinition fn, StyleContext ctx) {
        if (fileScopeNames.isEmpty()) return;
        for (IASTParameterDeclaration param : parametersOf(fn)) {
            String name = parameterName(param);
            if (name == null) continue;
            if (fileScopeNames.contains(name)) {
                flag(ctx, param, "parameter '" + name
                        + "' hides a variable of file scope");
            }
        }
    }

    // ─────────────────────────── helpers ───────────────────────────

    /**
     * The names visible in the scopes that enclose {@code decl}: the
     * variables declared in the enclosing blocks before it, the parameters of
     * the enclosing function, and the variables of file scope.
     */
    private Set<String> enclosingNames(IASTNode decl) {
        Set<String> names = new LinkedHashSet<>(fileScopeNames);
        IASTNode child = decl;
        for (IASTNode cur = decl.getParent(); cur != null;
                child = cur, cur = cur.getParent()) {
            if (cur instanceof IASTCompoundStatement cs) {
                for (IASTStatement st : cs.getStatements()) {
                    if (st == child) break;
                    if (st instanceof IASTDeclarationStatement ds) {
                        collectVariableNames(ds.getDeclaration(), names);
                    }
                }
            } else if (cur instanceof IASTFunctionDefinition fd) {
                for (IASTParameterDeclaration param : parametersOf(fd)) {
                    String name = parameterName(param);
                    if (name != null) names.add(name);
                }
            }
        }
        return names;
    }

    /** The names of the variables a simple declaration introduces. */
    private static void collectVariableNames(IASTDeclaration decl, Set<String> names) {
        if (!(decl instanceof IASTSimpleDeclaration sd)) return;
        if (sd.getDeclSpecifier() != null
                && sd.getDeclSpecifier().getStorageClass()
                    == org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier.sc_typedef) {
            return;
        }
        for (IASTDeclarator d : sd.getDeclarators()) {
            if (d == null || d instanceof IASTFunctionDeclarator) continue;
            IASTName name = d.getName();
            if (name == null) continue;
            String raw = name.getRawSignature();
            if (raw != null && !raw.isEmpty()) names.add(raw);
        }
    }

    /** The parameters of a function definition. */
    private static IASTParameterDeclaration[] parametersOf(IASTFunctionDefinition fn) {
        if (fn.getDeclarator() instanceof IASTStandardFunctionDeclarator fd) {
            return fd.getParameters();
        }
        return new IASTParameterDeclaration[0];
    }

    /** The declared name of a parameter, or {@code null} when it has none. */
    private static String parameterName(IASTParameterDeclaration param) {
        if (param.getDeclarator() == null) return null;
        IASTName name = param.getDeclarator().getName();
        if (name == null) return null;
        String raw = name.getRawSignature();
        return (raw == null || raw.isEmpty()) ? null : raw;
    }
}
