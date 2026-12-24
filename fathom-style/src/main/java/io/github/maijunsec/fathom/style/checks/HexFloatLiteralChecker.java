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

import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "hex-float-literal".
 *
 * <p>Detects: a floating constant written in hexadecimal, for example
 * {@code 0x1p3}.</p>
 *
 * <p>A hexadecimal floating constant is rare and hard to read; it is
 * usually a bit pattern that was meant to be written in decimal or in a
 * comment that explains what the bits stand for.</p>
 */
public final class HexFloatLiteralChecker extends AbstractStyleCheck {

    public HexFloatLiteralChecker() {
        super("hex-float-literal", "hexadecimal floating constant",
              REQUIRED, IASTLiteralExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTLiteralExpression lit)) return;
        if (lit.getKind() != IASTLiteralExpression.lk_float_constant) return;
        String raw = lit.getRawSignature();
        if (raw == null || raw.length() < 2) return;
        if (!raw.startsWith("0x") && !raw.startsWith("0X")) return;
        flag(ctx, lit, "hexadecimal floating constant: " + raw);
    }
}
