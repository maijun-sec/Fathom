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

import java.util.List;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTElaboratedTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNamedTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTProblemStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "variadic-args-used".
 *
 * <p>Detects: the use of a feature of the variadic argument header.</p>
 *
 * <p>Covers MISRA C++:2023 rule 21.10.1 (Required): the features of
 * {@code <cstdarg>} shall not be used. The header is the way a C++ program
 * reaches the C convention of a trailing argument list, and nothing checks
 * the values that travel through it: the caller and the callee have to
 * agree on the number of arguments and on their types by hand.</p>
 *
 * <h2>What is reported</h2>
 *
 * <p>The features of the header by name: a call to {@code va_start},
 * {@code va_arg}, {@code va_end} or {@code va_copy}, and a use of the type
 * {@code va_list}.</p>
 *
 * <p>What is <em>not</em> reported:</p>
 * <ul>
 *   <li>the {@code #include} of the header. The directive itself is not a
 *       use of a feature, and a finding on it points at the include rather
 *       than at the code that needs the feature;</li>
 *   <li>a variadic function. A function that declares a trailing argument
 *       list is not a use of the header, and reporting every
 *       {@code printf}-style wrapper in ordinary code would bury the rule
 *       in false positives.</li>
 * </ul>
 *
 * <p>The names are read from the source rather than from the type system:
 * the header is not parsed, so a call to one of its macros resolves to
 * nothing.</p>
 *
 * <p>One feature of the header does not survive the parser at all: the use
 * of {@code va_arg} reads as a functional cast - {@code va_arg(ap, int)} has
 * the shape of a cast to a type called {@code va_arg} - and the parser, which
 * does not know that name, keeps the statement as a problem statement. The
 * rule therefore reads the text of the statements the parser could not
 * parse, the way the rule for a break with a value does. The text of such a
 * statement is the text of the statement the parser gave up on, so a use the
 * parser did read is never reported twice.</p>
 */
public final class VariadicArgsUsedChecker extends AbstractStyleCheck {

    /** The macros of the variadic argument header. */
    private static final List<String> VARIADIC_FUNCTIONS = List.of(
            "va_start", "va_arg", "va_end", "va_copy");

    /** The type of the variadic argument header. */
    private static final Set<String> VARIADIC_TYPES = Set.of("va_list");

    public VariadicArgsUsedChecker() {
        super("variadic-args-used", "feature of the variadic argument header is used",
                REQUIRED, IASTFunctionCallExpression.class, IASTName.class,
                IASTProblemStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFunctionCallExpression call) {
            String name = LibraryRuleSupport.calleeSimpleName(call);
            if (!VARIADIC_FUNCTIONS.contains(name)) return;
            flag(ctx, call, "the variadic argument feature '" + name + "' is used");
            return;
        }
        if (node instanceof IASTName name) {
            if (!isTypeUse(name)) return;
            String spelled = LibraryRuleSupport.simpleName(
                    LibraryRuleSupport.rawName(name));
            if (!VARIADIC_TYPES.contains(spelled)) return;
            flag(ctx, name, "the variadic argument type '" + spelled + "' is used");
            return;
        }
        if (node instanceof IASTProblemStatement problem) {
            // The parser could not read the statement. A use of va_arg reads
            // as a functional cast, and the parser does not know the name.
            String text = problem.getRawSignature();
            for (String feature : VARIADIC_FUNCTIONS) {
                if (!mentions(text, feature)) continue;
                flag(ctx, problem, "the variadic argument feature '" + feature + "' is used");
            }
        }
    }

    /**
     * Whether the text names the given word.
     *
     * <p>The word has to stand on its own: a program that names a variable
     * {@code my_va_arg_t} does not use a feature of the header.</p>
     */
    private static boolean mentions(String text, String word) {
        if (text == null) return false;
        int from = 0;
        while (true) {
            int at = text.indexOf(word, from);
            if (at < 0) return false;
            boolean before = at == 0 || !isIdentifierChar(text.charAt(at - 1));
            int end = at + word.length();
            boolean after = end >= text.length() || !isIdentifierChar(text.charAt(end));
            if (before && after) return true;
            from = at + 1;
        }
    }

    /** Whether the character can be part of an identifier. */
    private static boolean isIdentifierChar(char c) {
        return Character.isLetterOrDigit(c) || c == '_';
    }

    // ─────────────────────────── helpers ───────────────────────────

    /**
     * Whether a name is a use of a type rather than of a value.
     *
     * <p>A type name sits in a type specifier, a value name does not. The
     * distinction is what keeps the declaration of a variable of the type
     * {@code va_list} - the declaration names the type - apart from a
     * variable that happens to be called {@code va_list}.</p>
     */
    private static boolean isTypeUse(IASTName name) {
        IASTNode parent = name.getParent();
        return parent instanceof IASTNamedTypeSpecifier
                || parent instanceof IASTElaboratedTypeSpecifier;
    }
}
