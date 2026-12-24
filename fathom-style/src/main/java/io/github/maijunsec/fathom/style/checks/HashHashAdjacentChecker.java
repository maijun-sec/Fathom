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
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTFunctionStyleMacroParameter;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorFunctionStyleMacroDefinition;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "hash-hash-adjacent".
 *
 * <p>Detects: a macro parameter that is used with the stringification
 * operator and with the token pasting operator at the same time - a
 * parameter that a {@code #} and a {@code ##} both apply to.</p>
 *
 * <p>Covers MISRA C++:2023 rule 19.3.2: the {@code #x ##} construct
 * shall not be used. The two operators disagree about what the
 * parameter becomes: {@code #} turns it into a string, {@code ##} turns
 * it into a token that is pasted onto its neighbour, and the
 * preprocessor applies them in an order the reader has to know.</p>
 */
public final class HashHashAdjacentChecker extends AbstractStyleCheck {

    /** How the parameters of a macro are used in its body. */
    private static final class Usage {
        boolean stringified;
        boolean pasted;
    }

    public HashHashAdjacentChecker() {
        super("hash-hash-adjacent",
              "macro parameter used with both # and ##",
              REQUIRED, IASTPreprocessorFunctionStyleMacroDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorFunctionStyleMacroDefinition macro)) {
            return;
        }
        String body = bodyOf(macro);
        for (String parameter : parametersOf(macro)) {
            Usage usage = usageOf(body, parameter);
            if (usage.stringified && usage.pasted) {
                flag(ctx, node, "macro parameter " + parameter
                        + " is used with both the # and the ## operator");
                return;
            }
        }
    }

    /** The replacement list of the macro. */
    private static String bodyOf(IASTPreprocessorFunctionStyleMacroDefinition macro) {
        try {
            String expansion = macro.getExpansion();
            return expansion == null ? "" : expansion;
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

    /**
     * How the parameter is used in the body of the macro.
     *
     * <p>A parameter that follows a single hash is stringified; a
     * parameter that touches a pair of hashes is pasted. Whitespace
     * around the operators does not matter - the preprocessor ignores
     * it.</p>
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
            if (hashBefore && !hashBefore2) usage.stringified = true;
            if ((hashBefore && hashBefore2) || (hashAfter && hashAfter2)) {
                usage.pasted = true;
            }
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
}
