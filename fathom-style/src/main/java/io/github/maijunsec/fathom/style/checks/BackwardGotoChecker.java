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

import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTGotoStatement;
import org.eclipse.cdt.core.dom.ast.IASTLabelStatement;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "backward-goto".
 *
 * <p>Detects: a goto that jumps backwards.</p>
 *
 * <p>A backward jump turns the code into a loop that the reader has to
 * follow to see where it ends, and it is the shape that hides a missing
 * exit condition. The rule compares the position of the goto with the
 * position of the label it names.</p>
 */
public final class BackwardGotoChecker extends AbstractStyleCheck {

    public BackwardGotoChecker() {
        super("backward-goto", "goto that jumps backwards",
              REQUIRED, IASTGotoStatement.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTGotoStatement stmt)) return;
        IASTName name = stmt.getName();
        if (name == null) return;
        IASTNode function = StyleContext.enclosingFunction(stmt);
        if (function == null) return;
        IASTLabelStatement label = findLabel(function, identifierOf(name));
        if (label == null) return;
        int gotoOffset = offsetOf(stmt);
        int labelOffset = offsetOf(label);
        if (gotoOffset < 0 || labelOffset < 0) return;
        if (labelOffset >= gotoOffset) return;
        flag(ctx, stmt, "goto jumps backwards");
    }

    /** The label statement with the given identifier, or null. */
    private static IASTLabelStatement findLabel(IASTNode scope, String identifier) {
        if (scope == null || identifier.isEmpty()) return null;
        if (scope instanceof IASTLabelStatement label) {
            IASTName name = label.getName();
            if (name != null && identifier.equals(identifierOf(name))) return label;
        }
        for (IASTNode kid : scope.getChildren()) {
            IASTLabelStatement found = findLabel(kid, identifier);
            if (found != null) return found;
        }
        return null;
    }

    /** The offset of the node in the file, or -1 when it has none. */
    private static int offsetOf(IASTNode node) {
        IASTFileLocation location;
        try {
            location = node.getFileLocation();
        } catch (UnsupportedOperationException ex) {
            return -1;
        }
        if (location == null) return -1;
        return location.getNodeOffset();
    }

    /** The identifier of a name. */
    private static String identifierOf(IASTName name) {
        char[] id = name.getSimpleID();
        if (id != null && id.length > 0) return new String(id);
        String text = name.toString();
        return text == null ? "" : text;
    }
}
