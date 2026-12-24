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

import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFieldDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "single-bit-signed-field".
 *
 * <p>Detects: a named single-bit bit-field of a signed type.</p>
 *
 * <p>A single-bit signed field can only hold 0 or -1, so a reader cannot
 * tell the two apart from the declaration alone. The field is usually a
 * flag, and a flag wants an unsigned type, where the single bit is simply
 * 0 or 1.</p>
 *
 * <p>Only fields whose type is written as a plain signed integer - or as an
 * explicit {@code signed} - are reported. A field whose type is a typedef or
 * a named type is left alone, because the underlying type cannot be read
 * from the declaration.</p>
 */
public final class SingleBitSignedFieldChecker extends AbstractStyleCheck {

    public SingleBitSignedFieldChecker() {
        super("single-bit-signed-field", "single-bit signed bit-field",
              REQUIRED, IASTFieldDeclarator.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFieldDeclarator declarator)) return;
        IASTExpression size = declarator.getBitFieldSize();
        if (size == null) return;
        if (!isOne(size)) return;
        if (declarator.getName() == null) return;
        IASTSimpleDeclSpecifier spec = simpleSpecOf(declarator);
        if (spec == null) return;
        if (!isSignedInteger(spec)) return;
        flag(ctx, node, "single-bit bit-field of a signed type");
    }

    /** Whether the bit-field size is the literal one. */
    private static boolean isOne(IASTExpression size) {
        if (!(size instanceof IASTLiteralExpression literal)) return false;
        if (literal.getKind() != IASTLiteralExpression.lk_integer_constant) return false;
        String text = new String(literal.getValue()).trim();
        int end = text.length();
        while (end > 0) {
            char c = text.charAt(end - 1);
            if (c == 'u' || c == 'U' || c == 'l' || c == 'L') {
                end--;
            } else {
                break;
            }
        }
        return "1".equals(text.substring(0, end));
    }

    /** Whether the declared type is a signed integer type. */
    private static boolean isSignedInteger(IASTSimpleDeclSpecifier spec) {
        if (spec.isUnsigned()) return false;
        int type = spec.getType();
        if (type == IASTSimpleDeclSpecifier.t_int) return true;
        return type == IASTSimpleDeclSpecifier.t_unspecified && spec.isSigned();
    }

    /** The simple type specifier of the declaration the field belongs to. */
    private static IASTSimpleDeclSpecifier simpleSpecOf(IASTNode node) {
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTSimpleDeclaration decl) {
                IASTDeclSpecifier spec = decl.getDeclSpecifier();
                return spec instanceof IASTSimpleDeclSpecifier simple ? simple : null;
            }
        }
        return null;
    }
}
