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
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorEndifStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIfdefStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIfndefStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIncludeStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorObjectStyleMacroDefinition;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "include-guard-missing".
 *
 * <p>Detects: a header file without an include guard - a header that no
 * {@code #ifndef} / {@code #define} pair wraps its own content.</p>
 *
 * <p>Covers MISRA C++:2023 rule 19.2.1: a header shall have an include
 * guard. Without one, a header that two translation units include
 * defines its symbols twice, and the definitions have to be made
 * {@code static} or {@code inline} to survive.</p>
 *
 * <p>The rule only applies to headers. A source file has nothing to
 * guard against, and the example file for the standard's rule is itself
 * a source file, so the rule stays silent on it.</p>
 */
public final class IncludeGuardMissingChecker extends AbstractStyleCheck {

    /** Whether the current file is a header. */
    private boolean header;

    /** Whether the current file carries an include guard. */
    private boolean guarded;

    /** The statement the finding is anchored on. */
    private IASTNode anchor;

    public IncludeGuardMissingChecker() {
        super("include-guard-missing", "header without an include guard",
              REQUIRED,
              IASTPreprocessorIncludeStatement.class,
              IASTPreprocessorIfdefStatement.class,
              IASTPreprocessorIfndefStatement.class);
    }

    @Override
    public void init(StyleContext ctx) {
        header = false;
        guarded = false;
        anchor = null;

        List<IASTPreprocessorStatement> statements = ordered(ctx.unit());
        for (IASTPreprocessorStatement ps : statements) {
            if (anchor == null && (ps instanceof IASTPreprocessorIncludeStatement
                    || ps instanceof IASTPreprocessorIfdefStatement
                    || ps instanceof IASTPreprocessorIfndefStatement)) {
                anchor = ps;
            }
        }
        header = anchor != null && isHeader(anchor, ctx);
        guarded = hasGuard(statements);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!header || guarded) return;
        if (node != anchor) return;
        flag(ctx, node, "header without an include guard: "
                + StyleContext.textOf(node));
    }

    /**
     * Whether the statements carry an include guard.
     *
     * <p>An include guard is an {@code #ifndef} whose guarded region
     * defines the macro the directive tests.</p>
     */
    private static boolean hasGuard(List<IASTPreprocessorStatement> statements) {
        Map<IASTPreprocessorIfndefStatement, String> tests = new IdentityHashMap<>();
        List<List<IASTPreprocessorStatement>> stack = new ArrayList<>();
        for (IASTPreprocessorStatement ps : statements) {
            if (ps instanceof IASTPreprocessorIfndefStatement iff) {
                tests.put(iff, macroName(iff));
                stack.add(new ArrayList<>());
            }
            if (!stack.isEmpty()) {
                stack.get(stack.size() - 1).add(ps);
            }
            if (ps instanceof IASTPreprocessorEndifStatement && !stack.isEmpty()) {
                List<IASTPreprocessorStatement> group = stack.remove(stack.size() - 1);
                for (IASTPreprocessorStatement member : group) {
                    if (!(member instanceof IASTPreprocessorIfndefStatement iff)) continue;
                    String tested = tests.get(iff);
                    if (tested == null) continue;
                    for (IASTPreprocessorStatement inner : group) {
                        if (inner instanceof IASTPreprocessorObjectStyleMacroDefinition macro
                                && tested.equals(macroName(macro))) {
                            return true;
                        }
                    }
                }
            }
        }
        return false;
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
        out.sort(Comparator.comparingInt(IncludeGuardMissingChecker::lineOf));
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

    /** Whether the file the node came from is a header. */
    private static boolean isHeader(IASTNode node, StyleContext ctx) {
        String name = fileNameOf(node, ctx);
        if (name == null) return false;
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.endsWith(".h") || lower.endsWith(".hpp") || lower.endsWith(".hh")
                || lower.endsWith(".hxx") || lower.endsWith(".h++")
                || lower.endsWith(".inl");
    }

    /**
     * The name of the file the node came from.
     *
     * <p>The context carries the file name in production. When it does not
     * (the test harness uses a placeholder), the node's own file location
     * carries the name the source was parsed under.</p>
     */
    private static String fileNameOf(IASTNode node, StyleContext ctx) {
        String name = ctx.file();
        if (name != null && !name.isBlank() && !name.startsWith("<")) return name;
        try {
            IASTFileLocation location = node.getFileLocation();
            if (location != null && location.getFileName() != null) {
                return location.getFileName();
            }
        } catch (UnsupportedOperationException ex) {
            // a synthesized node carries no location
        }
        return name;
    }
}
