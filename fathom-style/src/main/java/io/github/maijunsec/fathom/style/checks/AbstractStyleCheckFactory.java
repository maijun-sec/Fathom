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

import io.github.maijunsec.fathom.style.ast.AstChecker;
import io.github.maijunsec.fathom.style.ast.AstCheckerRegistry;

/**
 * The catalogue of rule implementations.
 *
 * <p>The list is discovered from the classpath rather than written out by
 * hand: every {@link AstChecker} implementation under
 * {@code io.github.maijunsec.fathom.style} is registered, and the generated rule catalogue
 * ({@code /ast-rule-catalog.txt}) says which rules are expected to exist.
 * The test suite checks the two against each other, so a rule that is in the
 * catalogue but has no implementation is a failing test rather than a silent
 * gap.</p>
 *
 * <p>The class stays for the callers that want "the whole suite" as a list
 * rather than as a registry.</p>
 */
public final class AbstractStyleCheckFactory {

    private AbstractStyleCheckFactory() {}

    /**
     * The full list of rule implementations, in catalogue order.
     */
    public static List<AstChecker> all() {
        List<AstChecker> out = new ArrayList<>();
        for (AstChecker c : new AstCheckerRegistry().builtins().enabledList()) {
            out.add(c);
        }
        return List.copyOf(out);
    }
}
