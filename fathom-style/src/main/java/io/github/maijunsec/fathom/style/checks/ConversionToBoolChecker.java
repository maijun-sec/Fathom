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

import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTTypeId;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTConversionName;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "conversion-to-bool".
 *
 * <p>Detects: a conversion operator to {@code bool}.</p>
 *
 * <p>A conversion to {@code bool} makes the class usable wherever a
 * condition is expected, and then the question of what the conversion
 * means is asked at every use: is the object true because it holds
 * something, because it is in a valid state, because the operation on it
 * succeeded? The reader of the calling code cannot answer it, and the
 * class quietly decides for every one of its uses.</p>
 *
 * <p>Writing the comparison out at the call site keeps the question where
 * it is asked.</p>
 *
 * <p>This is the shape MISRA C++:2023 rule 7.0.2 asks for: there shall be
 * no conversion to type {@code bool}.</p>
 */
public final class ConversionToBoolChecker extends AbstractStyleCheck {

    public ConversionToBoolChecker() {
        super("conversion-to-bool", "conversion operator to bool",
              REQUIRED, ICPPASTConversionName.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTConversionName conversion)) return;
        IASTTypeId typeId = conversion.getTypeId();
        if (typeId == null) return;
        String type = typeId.getRawSignature().trim();
        if (!"bool".equals(type)) return;
        flag(ctx, node, "conversion operator to bool");
    }
}
