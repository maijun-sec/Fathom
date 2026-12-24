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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "function-declared-after-use".
 *
 * <p>Detects: a call to a function whose declaration appears after the call
 * in the same translation unit.</p>
 *
 * <p>A function that is used before it is declared has to be declared again
 * somewhere else, or the call does not compile. The declaration that the
 * reader meets last is the one the compiler used, and it is easy to miss
 * that the two are not the same one.</p>
 *
 * <h2>Scope</h2>
 *
 * <p>Only functions that are declared in this translation unit are
 * considered. A name that is never declared here comes from an included
 * header and is not reported.</p>
 */
public final class FunctionDeclaredAfterUseChecker extends AbstractStyleCheck {

    /** The offsets of the declarations of every function of the unit. */
    private Map<String, List<Integer>> declarations = Map.of();

    public FunctionDeclaredAfterUseChecker() {
        super("function-declared-after-use", "function is used before it is declared",
                REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void init(StyleContext ctx) {
        Map<String, List<Integer>> map = new LinkedHashMap<>();
        ctx.unit().accept(new ASTVisitor() {
            {
                shouldVisitDeclarations = true;
            }
            @Override
            public int visit(IASTDeclaration decl) {
                collect(decl, map);
                return super.visit(decl);
            }
        });
        declarations = map;
    }

    @Override
    public void finish(StyleContext ctx) {
        declarations = Map.of();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        IASTExpression fnExpr = call.getFunctionNameExpression();
        if (!(fnExpr instanceof IASTIdExpression id)) return;
        IASTName name = id.getName();
        if (name == null || name.isQualified()) return;
        String raw = name.getRawSignature();
        if (raw == null || raw.isEmpty()) return;
        List<Integer> offsets = declarations.get(raw);
        if (offsets == null || offsets.isEmpty()) return;
        int use = offsetOf(name);
        if (use < 0) return;
        for (int declared : offsets) {
            if (declared <= use) return;      // a declaration comes first
        }
        flag(ctx, call, "call to '" + raw + "' before its declaration");
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Records the offset of every function declaration of the unit. */
    private static void collect(IASTNode node, Map<String, List<Integer>> map) {
        if (node instanceof IASTSimpleDeclaration sd) {
            for (IASTDeclarator d : sd.getDeclarators()) {
                record(d, map);
            }
            return;
        }
        if (node instanceof IASTFunctionDefinition fd) {
            record(fd.getDeclarator(), map);
        }
    }

    /** Records the offset of the name a declarator introduces. */
    private static void record(IASTDeclarator declarator,
                               Map<String, List<Integer>> map) {
        if (!(declarator instanceof IASTFunctionDeclarator fd)) return;
        IASTName name = fd.getName();
        if (name == null) return;
        String raw = name.getRawSignature();
        if (raw == null || raw.isEmpty()) return;
        int offset = offsetOf(name);
        if (offset < 0) return;
        map.computeIfAbsent(raw, k -> new ArrayList<>()).add(offset);
    }

    /** The offset of a node in its file, or {@code -1}. */
    private static int offsetOf(IASTNode node) {
        try {
            IASTFileLocation location = node.getFileLocation();
            if (location == null) return -1;
            return location.getNodeOffset();
        } catch (UnsupportedOperationException ex) {
            return -1;
        }
    }
}
