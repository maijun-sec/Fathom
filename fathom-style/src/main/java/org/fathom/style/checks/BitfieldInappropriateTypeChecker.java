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

import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFieldDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "bitfield-inappropriate-type".
 *
 * <p>Detects: a bit-field whose type is neither an integer type nor
 * {@code bool}.</p>
 *
 * <p>A bit-field packs whole bits into a storage unit, so only an integer
 * type or a boolean has a meaning for it. A floating point bit-field has no
 * portable layout at all, and most compilers reject it.</p>
 *
 * <p>The standard's rule 12.2.2 names the appropriate types: an integer
 * type, and {@code bool}, whose single bit is the one bit a boolean needs.
 * A signed bit-field is a different requirement - the one rule 12.2.3
 * makes - so it is not reported here.</p>
 *
 * <p>Only fields whose type is written out as a builtin type are reported.
 * A field whose type is a typedef, a class type or an enumeration cannot be
 * judged from the declaration, so it is left alone.</p>
 */
public final class BitfieldInappropriateTypeChecker extends AbstractStyleCheck {

    public BitfieldInappropriateTypeChecker() {
        super("bitfield-inappropriate-type", "bit-field of a non-integer type",
              REQUIRED, IASTFieldDeclarator.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFieldDeclarator declarator)) return;
        if (declarator.getBitFieldSize() == null) return;
        IASTSimpleDeclSpecifier spec = simpleSpecOf(declarator);
        if (spec == null) return;
        if (isIntegerType(spec)) return;
        flag(ctx, node, "bit-field of a non-integer type");
    }

    /** Whether the declared type is an integer type or a boolean. */
    private static boolean isIntegerType(IASTSimpleDeclSpecifier spec) {
        switch (spec.getType()) {
            case IASTSimpleDeclSpecifier.t_int:
            case IASTSimpleDeclSpecifier.t_char:
            case IASTSimpleDeclSpecifier.t_wchar_t:
            case IASTSimpleDeclSpecifier.t_int128:
            case IASTSimpleDeclSpecifier.t_char16_t:
            case IASTSimpleDeclSpecifier.t_char32_t:
                return true;
            case IASTSimpleDeclSpecifier.t_bool:
                // A boolean bit-field is the one bit a boolean needs.
                return true;
            case IASTSimpleDeclSpecifier.t_unspecified:
                // A bare "signed" or "unsigned" names an integer type too.
                return spec.isSigned() || spec.isUnsigned();
            default:
                return false;
        }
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
