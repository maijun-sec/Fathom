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
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTTemplateId;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "vector-bool".
 *
 * <p>Detects: the use of {@code std::vector<bool>} - a template
 * instantiation of {@code vector} whose element type is {@code bool}.</p>
 *
 * <p>Covered by MISRA C++:2023 rule 26.3.1 (Advisory): the container
 * adaptor packs its elements into bits, so the elements are not addressable
 * and the proxy the subscript returns is a temporary, which makes the
 * container behave unlike every other vector.</p>
 *
 * <p>The finding is reported on the template instantiation; a type
 * identifier that only names the element type of that instantiation is not
 * a second finding.</p>
 */
public final class VectorBoolChecker extends AbstractStyleCheck {

    public VectorBoolChecker() {
        super("vector-bool", "std::vector<bool> used",
              ADVISORY, ICPPASTTemplateId.class, IASTTypeId.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTTemplateId templateId)) return;
        if (!"vector".equals(LibraryRuleSupport.simpleName(
                LibraryRuleSupport.rawName(templateId.getTemplateName())))) return;
        IASTNode[] arguments = templateId.getTemplateArguments();
        if (arguments == null || arguments.length != 1) return;
        String element = arguments[0].getRawSignature();
        if (element == null) return;
        if (!"bool".equals(element.replaceAll("\\s+", ""))) return;
        flag(ctx, node, "std::vector<bool> used: the elements are packed into "
                + "bits and are not addressable");
    }
}
