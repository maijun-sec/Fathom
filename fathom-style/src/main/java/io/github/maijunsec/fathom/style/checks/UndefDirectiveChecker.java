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

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorMacroDefinition;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorUndefStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "undef-directive".
 *
 * <p>Detects: an {@code #undef} of a macro the file does not define - an
 * {@code #undef} whose macro was never defined in the same file.</p>
 *
 * <p>Covers MISRA C++:2023 rule 19.0.4: an {@code #undef} should only be
 * used for a macro that is defined in the same file. An {@code #undef} of
 * a macro another file defines removes a definition this file does not
 * own, and whether it has an effect at all depends on the include
 * order.</p>
 */
public final class UndefDirectiveChecker extends AbstractStyleCheck {

    /** The {@code #undef} directives whose macro the file does not define. */
    private final Set<IASTNode> foreign = Collections.newSetFromMap(
            new IdentityHashMap<>());

    public UndefDirectiveChecker() {
        super("undef-directive", "#undef of a macro the file does not define",
              ADVISORY, IASTPreprocessorUndefStatement.class);
    }

    @Override
    public void init(StyleContext ctx) {
        foreign.clear();
        Set<String> defined = new HashSet<>();
        for (IASTPreprocessorStatement ps : ordered(ctx.unit())) {
            if (ps instanceof IASTPreprocessorMacroDefinition macro) {
                defined.add(nameOf(macro));
                continue;
            }
            if (ps instanceof IASTPreprocessorUndefStatement undef) {
                String name = nameOf(undef);
                if (!defined.contains(name)) foreign.add(undef);
            }
        }
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!foreign.contains(node)) return;
        flag(ctx, node, "#undef of a macro that this file does not define: "
                + nameOf((IASTPreprocessorUndefStatement) node));
    }

    /** The name of the macro an {@code #undef} removes. */
    private static String nameOf(IASTPreprocessorUndefStatement undef) {
        try {
            return undef.getMacroName() == null ? "" : undef.getMacroName().toString();
        } catch (RuntimeException ex) {
            return "";
        }
    }

    /** The name of the macro a definition defines. */
    private static String nameOf(IASTPreprocessorMacroDefinition macro) {
        try {
            return macro.getName() == null ? "" : macro.getName().toString();
        } catch (RuntimeException ex) {
            return "";
        }
    }

    /** The preprocessor statements of the unit, in source order. */
    private static List<IASTPreprocessorStatement> ordered(IASTTranslationUnit unit) {
        IASTPreprocessorStatement[] all =
                unit == null ? null : unit.getAllPreprocessorStatements();
        if (all == null) return List.of();
        List<IASTPreprocessorStatement> out = new ArrayList<>(all.length);
        for (IASTPreprocessorStatement ps : all) {
            if (ps != null) out.add(ps);
        }
        out.sort(Comparator.comparingInt(UndefDirectiveChecker::lineOf));
        return out;
    }

    /** The line the node starts on, or 0 when it has no location. */
    private static int lineOf(IASTNode node) {
        try {
            IASTFileLocation location = node.getFileLocation();
            return location == null ? 0 : location.getStartingLineNumber();
        } catch (UnsupportedOperationException ex) {
            return 0;
        }
    }
}
