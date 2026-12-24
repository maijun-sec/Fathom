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
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTTemplateSpecialization;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "template-specialization".
 *
 * <p>Detects: an explicit template specialization.</p>
 *
 * <p>An explicit specialization ({@code template<> class Vec<int> {...}})
 * takes the behaviour of an instantiation away from the primary template,
 * so the primary template no longer describes what the class does for that
 * argument. The rule reports the specialization.</p>
 *
 * <h2>Predicate</h2>
 * <p>The rule is dispatched on the template specialization node itself: every
 * explicit specialization of a class or a function template is reported.</p>
 */
public final class TemplateSpecializationChecker extends AbstractStyleCheck {

    public TemplateSpecializationChecker() {
        super("template-specialization", "explicit template specialization",
                ADVISORY, ICPPASTTemplateSpecialization.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTTemplateSpecialization spec)) return;
        flag(ctx, spec, "explicit template specialization");
    }
}
