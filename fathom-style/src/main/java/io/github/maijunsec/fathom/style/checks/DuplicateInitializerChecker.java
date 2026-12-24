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

import java.util.HashMap;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTInitializer;
import org.eclipse.cdt.core.dom.ast.IASTInitializerList;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTDesignatedInitializer;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTDesignator;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "duplicate-initializer".
 *
 * <p>Detects: an element of an aggregate that is initialized more than
 * once.</p>
 *
 * <p>A designated initializer names the element it initializes. When the
 * same element is named twice, the second value silently overwrites the
 * first one, and which of the two survives is decided by the order of the
 * list.</p>
 */
public final class DuplicateInitializerChecker extends AbstractStyleCheck {

    public DuplicateInitializerChecker() {
        super("duplicate-initializer", "element initialized more than once",
              REQUIRED, IASTInitializerList.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTInitializerList list)) return;
        Map<String, IASTInitializer> seen = new HashMap<>();
        for (IASTInitializer initializer : list.getInitializers()) {
            if (!(initializer instanceof ICPPASTDesignatedInitializer designated)) continue;
            if (designated.getOperand() instanceof ICPPASTDesignatedInitializer) continue;
            String key = designatorKey(designated);
            if (key.isEmpty()) continue;
            if (seen.containsKey(key)) {
                flag(ctx, initializer, "element '" + key + "' is initialized more than once");
            } else {
                seen.put(key, initializer);
            }
        }
    }

    /**
     * The path of the element a designated initializer names.
     *
     * <p>The path is built from the whole chain of designators, so that
     * {@code .a.b} and {@code .a.c} are two different elements while two
     * initializers of {@code .a.b} are the same one.</p>
     */
    private static String designatorKey(ICPPASTDesignatedInitializer designated) {
        StringBuilder key = new StringBuilder();
        ICPPASTDesignatedInitializer current = designated;
        while (current != null) {
            for (ICPPASTDesignator designator : current.getDesignators()) {
                String text = designator.getRawSignature().trim();
                if (text.startsWith(".")) text = text.substring(1);
                if (key.length() > 0) key.append('.');
                key.append(text);
            }
            IASTNode parent = current.getParent();
            current = parent instanceof ICPPASTDesignatedInitializer outer ? outer : null;
        }
        return key.toString();
    }
}
