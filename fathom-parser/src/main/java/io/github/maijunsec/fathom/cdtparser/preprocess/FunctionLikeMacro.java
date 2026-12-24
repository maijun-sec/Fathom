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
package io.github.maijunsec.fathom.cdtparser.preprocess;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * R28: Data structure for function-like macros.
 *
 * <p>Corresponds to source of the form:
 * <pre>
 *   #define MIN(a, b)         ((a) &lt; (b) ? (a) : (b))
 *   #define PRINTF(fmt, ...)  printf(fmt, __VA_ARGS__)
 *   #define ASSERT(cond)      do { if (!(cond)) abort(); } while (0)
 * </pre>
 *
 * <p>Field semantics:
 * <ul>
 *   <li>{@link #name}: macro name. CDT is case-sensitive and follows the
 *       source casing.</li>
 *   <li>{@link #parameters}: list of parameters. An empty list with
 *       {@link #variadic}==false represents an "argument-less function-like
 *       macro" (rare but legal). When variadic==true, the last parameter
 *       (if any) must be {@code ...}.</li>
 *   <li>{@link #body}: raw body text. Kept verbatim to feed into CDT's
 *       ScannerInfo.</li>
 *   <li>{@link #variadic}: whether it has the {@code ...} variadic
 *       argument. Variadic macro arguments are referenced in the body via
 *       {@code __VA_ARGS__} (gcc style).</li>
 *   <li>{@link #complex}: true when the body contains {@code #}
 *       stringification or {@code ##} token-pasting. CDT may not be able to
 *       expand complex macros 1:1, so callers can choose not to inject
 *       them into ScannerInfo.</li>
 * </ul>
 */
public final class FunctionLikeMacro {

    private final String name;
    private final List<String> parameters;
    private final String body;
    private final boolean variadic;
    private final boolean complex;

    public FunctionLikeMacro(String name,
                             List<String> parameters,
                             String body,
                             boolean variadic,
                             boolean complex) {
        this.name = Objects.requireNonNull(name, "name");
        this.parameters = parameters == null
                ? List.of()
                : List.copyOf(parameters);
        this.body = body == null ? "" : body;
        this.variadic = variadic;
        this.complex = complex;
    }

    public String name() { return name; }
    public List<String> parameters() { return parameters; }
    public String body() { return body; }
    public boolean isVariadic() { return variadic; }
    public boolean isComplex() { return complex; }

    /**
     * Converts to a macro definition entry for CDT's {@code ScannerInfo}.
     *
     * <p>CDT accepts the {@code name(param1, param2, ...)=body} form. For
     * variadic macros, the ellipsis is appended directly to the end of the
     * parameter list.
     */
    public String toScannerInfoEntry() {
        StringBuilder sb = new StringBuilder(name).append("(");
        for (int i = 0; i < parameters.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append(parameters.get(i));
        }
        if (variadic) {
            if (!parameters.isEmpty()) sb.append(", ");
            sb.append("...");
        }
        sb.append(")=").append(body);
        return sb.toString();
    }

    @Override
    public String toString() {
        return "FunctionLikeMacro{" + toScannerInfoEntry() + "}";
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof FunctionLikeMacro that)) return false;
        return variadic == that.variadic
                && complex == that.complex
                && name.equals(that.name)
                && parameters.equals(that.parameters)
                && body.equals(that.body);
    }

    @Override
    public int hashCode() {
        return Objects.hash(name, parameters, body, variadic, complex);
    }

    /** Builder: see {@link MacroExpander#parseFunctionLike} for details. */
    public static Builder builder() { return new Builder(); }

    public static final class Builder {
        private String name;
        private final List<String> parameters = new ArrayList<>();
        private String body;
        private boolean variadic;
        private boolean complex;

        public Builder name(String name) { this.name = name; return this; }
        public Builder addParam(String p) { parameters.add(p); return this; }
        public Builder body(String body) { this.body = body; return this; }
        public Builder variadic(boolean v) { this.variadic = v; return this; }
        public Builder complex(boolean c) { this.complex = c; return this; }

        public FunctionLikeMacro build() {
            return new FunctionLikeMacro(name, parameters, body, variadic, complex);
        }
    }
}
