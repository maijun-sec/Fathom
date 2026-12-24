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

import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.Map;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTCaseStatement;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "duplicate-case-label".
 *
 * <p>Detects: a case label whose value another case label of the same
 * switch already uses.</p>
 *
 * <p>Two labels with the same value make the second one unreachable; the
 * compiler rejects the switch, and the second label is often a typo of
 * the first.</p>
 *
 * <p>The labels are compared as they are written, so two labels that
 * reach the same value in different ways - {@code case 1} and
 * {@code case 0x1} - are not reported.</p>
 */
public final class DuplicateCaseLabelChecker extends AbstractStyleCheck {

    /** The labels already seen, per switch statement. */
    private final Map<IASTSwitchStatement, Set<String>> seen =
            new IdentityHashMap<>();

    public DuplicateCaseLabelChecker() {
        super("duplicate-case-label", "duplicate case label in a switch",
              REQUIRED, IASTCaseStatement.class);
    }

    @Override
    public void init(StyleContext ctx) {
        seen.clear();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCaseStatement statement)) return;
        IASTExpression expression = statement.getExpression();
        if (expression == null) return;   // the default label
        String label = expression.getRawSignature();
        if (label == null || label.isEmpty()) return;
        IASTSwitchStatement owner = enclosingSwitch(statement);
        if (owner == null) return;
        Set<String> labels = seen.computeIfAbsent(owner, key -> new HashSet<>());
        if (!labels.add(label)) {
            flag(ctx, statement, "duplicate case label: " + label);
        }
    }

    /** The switch statement a node belongs to, or {@code null}. */
    private static IASTSwitchStatement enclosingSwitch(IASTNode node) {
        for (IASTNode current = node.getParent(); current != null; current = current.getParent()) {
            if (current instanceof IASTSwitchStatement statement) return statement;
        }
        return null;
    }
}
