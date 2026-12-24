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
package io.github.maijunsec.fathom.tac.ir;

/**
 * R607: single place that recognises "this operand is the address of
 * some object".
 *
 * <p>Before R607 the address of a named object was a string literal
 * ({@code TacConst("&data")}). Eight separate sites in
 * {@code fathom-dfa} re-implemented the same {@code startsWith("&")}
 * + {@code substring(1)} dance, each with its own quirks (one of them
 * truncated the name at the <em>first</em> underscore, so
 * {@code &my_data} became {@code "my"}).</p>
 *
 * <p>This class is the single recogniser. It understands two shapes:</p>
 * <ul>
 *   <li>the R607 shape — {@link TacOperand.TacConst} carrying an
 *       {@link TacOperand.AddressOf} payload;</li>
 *   <li>the legacy shape — {@link TacOperand.TacConst} carrying a
 *       {@link String} that starts with {@code "&"}. Hand-written IR
 *       and TAC text produced by older versions still use it, so it
 *       stays readable.</li>
 * </ul>
 *
 * <p>Both shapes answer the same two questions:</p>
 * <ul>
 *   <li>{@link #rootVariable} — <em>which object</em> does the
 *       pointer designate ({@code data} for {@code &data},
 *       {@code &data[3]} and {@code &data.field});</li>
 *   <li>{@link #designatedVariable} — <em>which variable</em> is
 *       written when the pointer is dereferenced. For an array
 *       element that is the array; for a struct field it is the
 *       qualified field name, so that resolving a field to its whole
 *       struct (and tainting every unrelated field with it) cannot
 *       happen by accident.</li>
 * </ul>
 */
public final class TacAddresses {

    private TacAddresses() { }

    /** True iff {@code op} is an address-of constant in either shape. */
    public static boolean isAddressOf(TacOperand op) {
        return addressOf(op) != null || legacyBaseName(op) != null;
    }

    /**
     * The R607 payload of {@code op}, or {@code null} when {@code op}
     * is not an R607-shaped address constant.
     */
    public static TacOperand.AddressOf addressOf(TacOperand op) {
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof TacOperand.AddressOf a) return a;
        }
        return null;
    }

    /**
     * The variable name encoded in a legacy {@code "&name"} string
     * constant, or {@code null}.
     *
     * <p>Legacy constants cannot express a member path, so the name is
     * truncated at the first {@code '['} or {@code '.'} — the root
     * object is all that is recoverable.</p>
     */
    public static String legacyBaseName(TacOperand op) {
        if (!(op instanceof TacOperand.TacConst c)) return null;
        Object v = c.value();
        if (!(v instanceof String s)) return null;
        if (!s.startsWith("&") || s.length() <= 1) return null;
        String rest = s.substring(1);
        int bracket = rest.indexOf('[');
        if (bracket >= 0) rest = rest.substring(0, bracket);
        int dot = rest.indexOf('.');
        if (dot >= 0) rest = rest.substring(0, dot);
        rest = rest.trim();
        return rest.isEmpty() ? null : rest;
    }

    /**
     * The object whose storage {@code op} designates, or {@code null}
     * when {@code op} is not an address.
     */
    public static String rootVariable(TacOperand op) {
        TacOperand.AddressOf a = addressOf(op);
        if (a != null) {
            return a.designatesNamedObject() ? a.baseName() : null;
        }
        return legacyBaseName(op);
    }

    /**
     * The variable that is written when {@code op} is dereferenced, or
     * {@code null} when {@code op} is not an address.
     *
     * @see TacOperand.AddressOf#designatedVariable()
     */
    public static String designatedVariable(TacOperand op) {
        TacOperand.AddressOf a = addressOf(op);
        if (a != null) {
            return a.designatesNamedObject() ? a.designatedVariable() : null;
        }
        return legacyBaseName(op);
    }
}
