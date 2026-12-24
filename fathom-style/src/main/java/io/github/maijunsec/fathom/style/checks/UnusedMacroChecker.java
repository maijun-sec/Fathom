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

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.regex.Pattern;

import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIfdefStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIfndefStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorMacroDefinition;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "unused-macro".
 *
 * <p>Detects: a macro that is defined in the translation unit and never
 * used.</p>
 *
 * <h2>How the uses are counted</h2>
 * <p>The AST parser does not expand macros, so a macro that is used stays
 * an identifier in the tree. A use is therefore:</p>
 * <ul>
 *   <li>an identifier expression whose text is the macro name - for a
 *       function-like macro the parser puts the whole call into the name,
 *       so the name has to be the start of that text;</li>
 *   <li>a literal expression whose text is the macro name - the parser
 *       models an unexpanded macro used in an expression as a literal that
 *       carries the macro name, and for a function-like macro the literal
 *       carries the whole call as well;</li>
 *   <li>a mention of the macro in a conditional compilation directive: the
 *       name of an {@code #ifdef} or an {@code #ifndef}, and the condition
 *       of an {@code #if}.</li>
 * </ul>
 * <p>The definition itself is not part of the tree, so it is not counted as
 * a use.</p>
 */
public final class UnusedMacroChecker extends AbstractStyleCheck {

    public UnusedMacroChecker() {
        super("unused-macro", "macro defined but never used",
              ADVISORY, IASTPreprocessorMacroDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorMacroDefinition definition)) return;
        IASTName name = definition.getName();
        if (name == null) return;
        String macro = name.getRawSignature();
        if (macro == null || macro.isEmpty()) return;
        if (countUses(ctx, macro) > 0) return;
        flag(ctx, definition, "unused macro: " + macro);
    }

    /** The number of uses of the macro name in the unit. */
    private static int countUses(StyleContext ctx, String macro) {
        int count = countUsesInTree(ctx.unit(), macro);
        for (org.eclipse.cdt.core.dom.ast.IASTPreprocessorStatement statement
                : ctx.unit().getAllPreprocessorStatements()) {
            if (statement == null) continue;
            if (statement instanceof IASTPreprocessorIfdefStatement ifdef) {
                if (names(ifdef.getMacroReference(), macro)) count++;
                continue;
            }
            if (statement instanceof IASTPreprocessorIfndefStatement ifndef) {
                if (names(ifndef.getMacroReference(), macro)) count++;
                continue;
            }
            if (statement instanceof IASTPreprocessorIfStatement conditional) {
                char[] condition = conditional.getCondition();
                if (condition != null && mentions(new String(condition), macro)) {
                    count++;
                }
            }
        }
        return count;
    }

    /** The number of identifier uses of the macro name in the tree. */
    private static int countUsesInTree(IASTNode root, String macro) {
        int count = 0;
        Deque<IASTNode> stack = new ArrayDeque<>();
        stack.push(root);
        while (!stack.isEmpty()) {
            IASTNode node = stack.pop();
            if (node instanceof IASTIdExpression id) {
                IASTName name = id.getName();
                if (name != null && startsWithName(name.getRawSignature(), macro)) {
                    count++;
                }
            } else if (node instanceof IASTLiteralExpression literal) {
                if (startsWithName(literal.getRawSignature(), macro)) count++;
            }
            pushChildren(node, stack);
        }
        return count;
    }

    /** True when the text is the macro name or a call of the macro. */
    private static boolean startsWithName(String text, String macro) {
        if (text == null) return false;
        String trimmed = text.trim();
        if (trimmed.equals(macro)) return true;
        return Pattern.compile("^" + Pattern.quote(macro) + "\\s*\\(")
                .matcher(trimmed)
                .find();
    }

    /** True when the name node carries the macro name. */
    private static boolean names(IASTName name, String macro) {
        return name != null && macro.equals(name.getRawSignature());
    }

    /** True when the condition text mentions the macro on a word boundary. */
    private static boolean mentions(String text, String macro) {
        return Pattern.compile("\\b" + Pattern.quote(macro) + "\\b")
                .matcher(text)
                .find();
    }

    /** Push the children of a node onto the work stack. */
    private static void pushChildren(IASTNode node, Deque<IASTNode> stack) {
        IASTNode[] children;
        try {
            children = node.getChildren();
        } catch (RuntimeException ex) {
            return;
        }
        if (children == null) return;
        for (IASTNode child : children) {
            if (child != null) stack.push(child);
        }
    }
}
