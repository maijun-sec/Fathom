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
package io.github.maijunsec.fathom.dfa.store;

import java.util.Objects;

/**
 * The immutable identity of a function in the global TAC store.
 *
 * <p>Functions are identified by their mangled name when available
 * (the common case for C++), or otherwise by a synthetic
 * file:function:line triple to avoid collisions.</p>
 *
 * <p>A definition that lives in a FILE is named by two parts: the
 * namespace carries the file (and, where the file alone does not tell
 * two definitions apart, the class the definition belongs to), and the
 * symbol carries the leaf name of the definition.  The SYMBOL stays the
 * leaf name on purpose: a call site names the callee by the leaf name,
 * and every consumer that matches a call by that name - the call
 * graph's name index, the by-name tables of the checkers - keeps
 * working without a global refactor.</p>
 */
public record GlobalFunctionId(String namespace, String symbol) {

    /** The namespace of a definition that lives in a file. */
    private static final String FILE_NAMESPACE = "file:";

    /**
     * The separator between the file and the qualifier inside a file
     * namespace.  It cannot occur in a file name, because the file part
     * of the namespace is escaped (see {@link #escape}).
     */
    private static final String QUALIFIER_SEPARATOR = "#";

    /** The hex digits of the percent-encoding. */
    private static final char[] HEX = "0123456789ABCDEF".toCharArray();

    public GlobalFunctionId {
        Objects.requireNonNull(namespace, "namespace");
        Objects.requireNonNull(symbol, "symbol");
        if (namespace.isBlank()) throw new IllegalArgumentException("namespace is blank");
        if (symbol.isBlank())    throw new IllegalArgumentException("symbol is blank");
    }

    @Override public String toString() { return namespace + "::" + symbol; }

    /**
     * The identity of a definition that belongs to no class.
     *
     * @param file     the translation unit the definition is in
     * @param function the leaf name of the definition
     * @return the identity of the definition
     */
    public static GlobalFunctionId ofFileFunction(String file, String function) {
        return ofFileFunction(file, function, "");
    }

    /**
     * R407: the identity of a definition inside a translation unit.
     *
     * <p>The FILE alone does not name a definition.  Two classes in one
     * file may define a method of the SAME name, and those are two
     * different functions - with one id for both the second
     * registration replaced the first: the store then held one of the
     * two, and the defect inside the other one was never reported.</p>
     *
     * <p>Where the leaf name is ambiguous in its file, the class the
     * definition belongs to therefore joins the NAMESPACE.  It is
     * carried there and not in the symbol, because a call site names
     * the callee by the leaf name alone.</p>
     *
     * @param file      the translation unit the definition is in
     * @param function  the leaf name of the definition
     * @param qualifier the class (or namespace) the definition belongs
     *                  to, or null/empty when it belongs to none
     * @return the identity of the definition
     */
    public static GlobalFunctionId ofFileFunction(String file, String function,
                                                  String qualifier) {
        String ns = FILE_NAMESPACE + escape(file);
        if (qualifier != null && !qualifier.isEmpty()) {
            ns = ns + QUALIFIER_SEPARATOR + qualifier;
        }
        return new GlobalFunctionId(ns, function);
    }

    /**
     * The file the definition lives in.
     *
     * @return the file name, or null when the id names no file
     */
    public String fileName() {
        if (!namespace.startsWith(FILE_NAMESPACE)) return null;
        String rest = namespace.substring(FILE_NAMESPACE.length());
        int sep = rest.indexOf(QUALIFIER_SEPARATOR);
        return unescape(sep < 0 ? rest : rest.substring(0, sep));
    }

    /**
     * The class (or the namespace) the definition belongs to.
     *
     * @return the qualifier, or the empty string when the definition
     *         belongs to none
     */
    public String qualifier() {
        if (!namespace.startsWith(FILE_NAMESPACE)) return "";
        String rest = namespace.substring(FILE_NAMESPACE.length());
        int sep = rest.indexOf(QUALIFIER_SEPARATOR);
        return sep < 0 ? "" : rest.substring(sep + 1);
    }

    /**
     * Escape the characters that would make a file namespace ambiguous.
     *
     * <p>The qualifier is separated from the file by a {@code '#'}, so a
     * file name that carries one would make the namespace impossible to
     * read back.  The file part is therefore percent-encoded, and the
     * encoding is a single pass, so the two escaped characters cannot
     * be confused with each other.</p>
     */
    private static String escape(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '%' || c == '#') {
                sb.append('%').append(HEX[(c >> 4) & 0xF]).append(HEX[c & 0xF]);
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    /** The inverse of {@link #escape}. */
    private static String unescape(String s) {
        if (s.indexOf('%') < 0) return s;
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '%' && i + 2 < s.length()) {
                int hi = Character.digit(s.charAt(i + 1), 16);
                int lo = Character.digit(s.charAt(i + 2), 16);
                if (hi >= 0 && lo >= 0) {
                    sb.append((char) ((hi << 4) | lo));
                    i += 2;
                    continue;
                }
            }
            sb.append(c);
        }
        return sb.toString();
    }
}
