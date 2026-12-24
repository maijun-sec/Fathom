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
import java.util.Comparator;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorEndifStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIfndefStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorObjectStyleMacroDefinition;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "ifndef-directive".
 *
 * <p>Detects: an {@code #ifndef} directive whose guarded region does not
 * define the macro the directive tests.</p>
 *
 * <p>The one legitimate use of {@code #ifndef} is the include guard: test
 * that the guard macro is not defined yet, define it, and let the body
 * through. An {@code #ifndef} that never defines the tested macro is
 * testing for the <em>absence</em> of something another file is expected
 * to define, and the branch it takes then depends on the include order
 * rather than on the code.</p>
 *
 * <p>An {@code #ifndef} whose macro was already defined earlier in the
 * same file is inactive and is left alone: the guarded region never
 * reaches the compiler.</p>
 */
public final class IfndefDirectiveChecker extends AbstractStyleCheck {

    /** What the rule knows about one {@code #ifndef} directive. */
    private static final class Guard {
        final String macro;
        final boolean definedBefore;
        boolean definesMacro;

        Guard(String macro, boolean definedBefore) {
            this.macro = macro;
            this.definedBefore = definedBefore;
        }
    }

    /** What the rule knows about each {@code #ifndef} of the current file. */
    private final Map<IASTNode, Guard> guards = new IdentityHashMap<>();

    public IfndefDirectiveChecker() {
        super("ifndef-directive",
              "#ifndef directive that does not define the tested macro",
              ADVISORY, IASTPreprocessorIfndefStatement.class);
    }

    @Override
    public void init(StyleContext ctx) {
        guards.clear();
        Set<String> defined = new HashSet<>();
        List<List<IASTPreprocessorStatement>> stack = new ArrayList<>();
        for (IASTPreprocessorStatement ps : ordered(ctx.unit())) {
            if (isOpen(ps)) {
                stack.add(new ArrayList<>());
            }
            if (!stack.isEmpty()) {
                stack.get(stack.size() - 1).add(ps);
            }
            if (ps instanceof IASTPreprocessorObjectStyleMacroDefinition macro) {
                defined.add(macroName(macro));
            }
            if (ps instanceof IASTPreprocessorIfndefStatement iff) {
                String macro = macroName(iff);
                guards.put(iff, new Guard(macro, defined.contains(macro)));
            }
            if (ps instanceof IASTPreprocessorEndifStatement && !stack.isEmpty()) {
                List<IASTPreprocessorStatement> group = stack.remove(stack.size() - 1);
                for (IASTPreprocessorStatement member : group) {
                    if (!(member instanceof IASTPreprocessorIfndefStatement iff)) continue;
                    Guard guard = guards.get(iff);
                    if (guard == null) continue;
                    for (IASTPreprocessorStatement inner : group) {
                        if (inner instanceof IASTPreprocessorObjectStyleMacroDefinition macro
                                && guard.macro.equals(macroName(macro))) {
                            guard.definesMacro = true;
                        }
                    }
                }
            }
        }
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorIfndefStatement iff)) return;
        Guard guard = guards.get(iff);
        if (guard == null || guard.definedBefore || guard.definesMacro) return;
        flag(ctx, node, "#ifndef directive does not define the tested macro: "
                + guard.macro);
    }

    /** Whether the statement opens a conditional-compilation group. */
    private static boolean isOpen(IASTPreprocessorStatement ps) {
        return ps instanceof IASTPreprocessorIfndefStatement;
    }

    /** The name of the macro an {@code #ifndef} tests. */
    private static String macroName(IASTPreprocessorIfndefStatement iff) {
        try {
            IASTNode name = iff.getMacroReference();
            return name == null ? "" : name.toString();
        } catch (RuntimeException ex) {
            return "";
        }
    }

    /** The name of the macro an object-like macro defines. */
    private static String macroName(IASTPreprocessorObjectStyleMacroDefinition macro) {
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
        out.sort(Comparator.comparingInt(IfndefDirectiveChecker::lineOf));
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
