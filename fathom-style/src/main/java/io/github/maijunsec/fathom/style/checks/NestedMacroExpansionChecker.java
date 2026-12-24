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
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTFunctionStyleMacroParameter;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorFunctionStyleMacroDefinition;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorMacroDefinition;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorObjectStyleMacroDefinition;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "nested-macro-expansion".
 *
 * <p>Detects: a macro that expands into another macro - a function-like
 * macro that uses one of its parameters both with an operator and without
 * one, and an object-like macro whose whole body is the name of another
 * macro.</p>
 *
 * <p>Covers MISRA C++:2023 rule 19.3.3: a macro parameter that is used
 * shall not be further expanded. In {@code #define MIXED(x) (#x) x} the
 * parameter is stringified in one position and expanded in the other, so
 * the same macro expands into two different things depending on where the
 * parameter sits - and the difference is not visible in the source.</p>
 *
 * <p>An object-like macro whose body is the name of another macro is the
 * same problem without a parameter: the reader has to chase two levels
 * to know what the name stands for.</p>
 */
public final class NestedMacroExpansionChecker extends AbstractStyleCheck {

    /** How the parameters of a macro are used in its body. */
    private static final class Usage {
        boolean plain;
        boolean stringified;
        boolean pasted;

        boolean suppressed() { return stringified || pasted; }
    }

    /** The macro definitions of the current file, in source order. */
    private final List<IASTPreprocessorMacroDefinition> definitions = new ArrayList<>();

    /** The position of each macro definition in {@link #definitions}. */
    private final Map<IASTNode, Integer> order = new IdentityHashMap<>();

    public NestedMacroExpansionChecker() {
        super("nested-macro-expansion", "macro that expands into another macro",
              REQUIRED,
              IASTPreprocessorFunctionStyleMacroDefinition.class,
              IASTPreprocessorObjectStyleMacroDefinition.class);
    }

    @Override
    public void init(StyleContext ctx) {
        definitions.clear();
        order.clear();
        for (IASTPreprocessorStatement ps : ordered(ctx.unit())) {
            if (ps instanceof IASTPreprocessorMacroDefinition macro) {
                order.put(macro, definitions.size());
                definitions.add(macro);
            }
        }
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTPreprocessorFunctionStyleMacroDefinition macro) {
            String body = bodyOf(macro);
            for (String parameter : parametersOf(macro)) {
                Usage usage = usageOf(body, parameter);
                if (usage.suppressed() && usage.plain) {
                    flag(ctx, node, "macro parameter " + parameter
                            + " is used with and without an operator: the macro"
                            + " expands into another macro in one position"
                            + " and into its own text in the other");
                    return;
                }
            }
            return;
        }
        if (node instanceof IASTPreprocessorObjectStyleMacroDefinition macro) {
            String body = bodyOf(macro).trim();
            if (!isSingleIdentifier(body)) return;
            if (!definedEarlier(macro, body)) return;
            flag(ctx, node, "macro expands into another macro: " + body);
        }
    }

    /** Whether the macro names a macro that the file defines before it. */
    private boolean definedEarlier(IASTPreprocessorMacroDefinition macro, String name) {
        Integer index = order.get(macro);
        if (index == null) return false;
        for (int i = 0; i < index; i++) {
            if (name.equals(nameOf(definitions.get(i)))) return true;
        }
        return false;
    }

    /** The replacement list of the macro. */
    private static String bodyOf(IASTPreprocessorMacroDefinition macro) {
        try {
            String expansion = macro.getExpansion();
            return expansion == null ? "" : expansion;
        } catch (RuntimeException ex) {
            return "";
        }
    }

    /** The name of the macro. */
    private static String nameOf(IASTPreprocessorMacroDefinition macro) {
        try {
            return macro.getName() == null ? "" : macro.getName().toString();
        } catch (RuntimeException ex) {
            return "";
        }
    }

    /** The names of the macro's own parameters. */
    private static List<String> parametersOf(
            IASTPreprocessorFunctionStyleMacroDefinition macro) {
        List<String> names = new ArrayList<>();
        try {
            IASTFunctionStyleMacroParameter[] parameters = macro.getParameters();
            if (parameters == null) return names;
            for (IASTFunctionStyleMacroParameter parameter : parameters) {
                if (parameter == null) continue;
                String name = parameter.getParameter();
                if (name != null && !name.isBlank()) names.add(name);
            }
        } catch (RuntimeException ex) {
            return names;
        }
        return names;
    }

    /** Whether the text is a single identifier. */
    private static boolean isSingleIdentifier(String text) {
        if (text.isEmpty()) return false;
        char first = text.charAt(0);
        if (!Character.isLetter(first) && first != '_') return false;
        for (int i = 1; i < text.length(); i++) {
            char c = text.charAt(i);
            if (!Character.isLetterOrDigit(c) && c != '_') return false;
        }
        return true;
    }

    /**
     * How the parameter is used in the body of the macro.
     *
     * <p>A parameter that follows a single hash is stringified; a
     * parameter that touches a pair of hashes is pasted. Both operators
     * stop the parameter from being expanded, so an occurrence that
     * carries one of them is not a plain use. Whitespace around the
     * operators does not matter - the preprocessor ignores it.</p>
     */
    private static Usage usageOf(String body, String parameter) {
        Usage usage = new Usage();
        int i = 0;
        int n = body.length();
        while (i < n) {
            char c = body.charAt(i);
            if (!Character.isLetter(c) && c != '_') {
                i++;
                continue;
            }
            int start = i;
            while (i < n && (Character.isLetterOrDigit(body.charAt(i))
                    || body.charAt(i) == '_')) {
                i++;
            }
            if (!body.substring(start, i).equals(parameter)) continue;
            int end = i;
            boolean hashBefore = hashBefore(body, start);
            boolean hashBefore2 = hashBefore2(body, start);
            boolean hashAfter = hashAfter(body, end);
            boolean hashAfter2 = hashAfter2(body, end);
            boolean stringified = hashBefore && !hashBefore2;
            boolean pasted = (hashBefore && hashBefore2) || (hashAfter && hashAfter2);
            if (stringified) usage.stringified = true;
            if (pasted) usage.pasted = true;
            if (!stringified && !pasted) usage.plain = true;
        }
        return usage;
    }

    /** Whether a single hash stands right before the position. */
    private static boolean hashBefore(String body, int start) {
        int i = start - 1;
        while (i >= 0 && Character.isWhitespace(body.charAt(i))) i--;
        return i >= 0 && body.charAt(i) == '#';
    }

    /** Whether a pair of hashes stands right before the position. */
    private static boolean hashBefore2(String body, int start) {
        int i = start - 1;
        while (i >= 0 && Character.isWhitespace(body.charAt(i))) i--;
        if (i < 1 || body.charAt(i) != '#') return false;
        int j = i - 1;
        while (j >= 0 && Character.isWhitespace(body.charAt(j))) j--;
        return j >= 0 && body.charAt(j) == '#';
    }

    /** Whether a single hash stands right after the position. */
    private static boolean hashAfter(String body, int end) {
        int i = end;
        while (i < body.length() && Character.isWhitespace(body.charAt(i))) i++;
        return i < body.length() && body.charAt(i) == '#';
    }

    /** Whether a pair of hashes stands right after the position. */
    private static boolean hashAfter2(String body, int end) {
        int i = end;
        while (i < body.length() && Character.isWhitespace(body.charAt(i))) i++;
        if (i >= body.length() || body.charAt(i) != '#') return false;
        int j = i + 1;
        while (j < body.length() && Character.isWhitespace(body.charAt(j))) j++;
        return j < body.length() && body.charAt(j) == '#';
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
        out.sort(Comparator.comparingInt(NestedMacroExpansionChecker::lineOf));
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
