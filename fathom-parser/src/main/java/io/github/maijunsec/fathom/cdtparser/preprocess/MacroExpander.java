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
import java.util.Map;

/**
 * R28: Parses #define macros in user source code.
 *
 * <p>Supports:
 * <ul>
 *   <li><b>object-like</b>: {@code #define NAME body} (single line /
 *       line-continuation \ concatenation)</li>
 *   <li><b>function-like</b>: {@code #define NAME(p1, p2, ...) body},
 *       including variadic ({@code ...} / {@code __VA_ARGS__})</li>
 *   <li><b>Simple line continuation</b>: trailing {@code \} joins a
 *       multi-line body</li>
 *   <li>Stringification {@code #param} and token-pasting {@code a ## b}
 *       in parameterized macros are recognized as "complex macros";
 *       callers may choose not to expand them</li>
 * </ul>
 *
 * <p>Not supported:
 * <ul>
 *   <li>Macro recursion (self-reference / mutual reference) — skipped</li>
 *   <li>{@code #undef}, {@code #if/#ifdef/#endif} conditional macros —
 *       handled by CDT itself</li>
 *   <li>C++ user-defined literals {@code operator""_xxx} — unrelated to
 *       #define</li>
 * </ul>
 *
 * <p>Typical usage:
 * <pre>
 *   MacroExpander ex = new MacroExpander();
 *   List&lt;ObjectLike&gt; objects = ex.parseObjectLike(source);
 *   List&lt;FunctionLikeMacro&gt; functions = ex.parseFunctionLike(source);
 *   for (FunctionLikeMacro m : functions) {
 *       scannerInfo.put(m.name(), m.toScannerInfoEntry());
 *   }
 * </pre>
 */
public final class MacroExpander {

    /** Single-line object-like macro: {@code #define NAME body}. */
    public record ObjectLike(String name, String body) {}

    public MacroExpander() {}

    /**
     * Extracts object-like macros from source.
     *
     * <p>Rules:
     * <ol>
     *   <li>Scan line by line (split by {@code \\R}), skipping lines that
     *       start with {@code #} but are not {@code #define}
     *       ({@code #include} / {@code #if} etc.).</li>
     *   <li>Use the {@code \} continuation character to join a multi-line
     *       body into one line.</li>
     *   <li>Split the macro name and body at the first whitespace; if the
     *       name is immediately followed by {@code (}, treat it as
     *       function-like and leave it to {@link #parseFunctionLike}.</li>
     *   <li>Skip the case of {@code #define NAME} with no body.</li>
     *   <li>If the body contains {@code ##} / {@code #} (parameter
     *       stringification), treat it as a complex macro; still return it
     *       here (this method only returns pure object-like macros without
     *       a flag; the caller checks on its own).</li>
     * </ol>
     */
    public List<ObjectLike> parseObjectLike(String source) {
        List<ObjectLike> out = new ArrayList<>();
        if (source == null || source.isEmpty()) return out;
        // Step 1: concatenate all #define lines (with continuation) into full logical lines
        List<String> logical = joinDefineLines(source);
        // Step 2: extract (name, body) from each logical line
        for (String line : logical) {
            ObjectLike ol = tryParseObjectLike(line);
            if (ol != null) out.add(ol);
        }
        return out;
    }

    /**
     * Expands all {@code #define ...} logical lines (including {@code \}
     * continuations) in the source into a list of single logical lines.
     * Non-#define lines are ignored.
     *
     * <p>State machine: {@code inDefine} tracks whether we are accumulating
     * a macro definition; {@code expectingContinuation} tracks whether the
     * previous line ended with {@code \}, i.e. waiting for the next line to
     * be a continuation. Only when both are true will the next line be
     * appended to the current body.
     */
    private static List<String> joinDefineLines(String source) {
        List<String> out = new ArrayList<>();
        if (source == null || source.isEmpty()) return out;
        String[] lines = source.split("\\R", -1);
        StringBuilder cur = new StringBuilder();
        boolean inDefine = false;
        boolean expectingContinuation = false;
        for (String raw : lines) {
            String trimmed = raw.trim();
            if (!inDefine) {
                if (trimmed.startsWith("#define")) {
                    cur.setLength(0);
                    cur.append(raw);
                    inDefine = true;
                    expectingContinuation =
                            trimmed.endsWith("\\") || trimmed.endsWith("\\\\");
                }
                continue;
            }
            // inDefine state
            if (expectingContinuation) {
                // previous line ended with \ - current line belongs to the macro body
                if (trimmed.endsWith("\\") || trimmed.endsWith("\\\\")) {
                    int end = raw.length();
                    while (end > 0 && (raw.charAt(end - 1) == '\\'
                            || raw.charAt(end - 1) == ' '
                            || raw.charAt(end - 1) == '\t')) {
                        end--;
                    }
                    cur.append(' ').append(raw, 0, end);
                    // expectingContinuation stays true
                } else {
                    // previous line ended with \ ; this line is the last line of the body
                    cur.append(' ').append(raw);
                    out.add(cur.toString());
                    cur.setLength(0);
                    inDefine = false;
                    expectingContinuation = false;
                }
            } else {
                // previous line did not end with \ - the macro is finished
                if (trimmed.startsWith("#define")) {
                    // new #define: flush current
                    out.add(cur.toString());
                    cur.setLength(0);
                    cur.append(raw);
                    inDefine = true;
                    expectingContinuation =
                            trimmed.endsWith("\\") || trimmed.endsWith("\\\\");
                } else if (trimmed.startsWith("#")) {
                    // other preprocessor directives (#if/#ifdef/#endif/#include, etc.): flush
                    out.add(cur.toString());
                    cur.setLength(0);
                    inDefine = false;
                    expectingContinuation = false;
                } else {
                    // ordinary code line: flush the current macro definition (should not appear,
                    // because ordinary lines inside a multi-line macro body belong to the macro;
                    // this branch actually handles "a new statement after the macro body ends").
                    // We flush and discard the current line.
                    out.add(cur.toString());
                    cur.setLength(0);
                    inDefine = false;
                    expectingContinuation = false;
                }
            }
        }
        if (inDefine && cur.length() > 0) {
            out.add(cur.toString());
        }
        return out;
    }

    private ObjectLike tryParseObjectLike(String joined) {
        String t = joined.trim();
        if (!t.startsWith("#define")) return null;
        String tail = t.substring("#define".length()).trim();
        if (tail.isEmpty()) return null;
        int sp = indexOfUnquotedSpace(tail);
        if (sp < 0) {
            // R618: `#define NAME` with no body is a valid macro - it
            // expands to nothing.  Dropping it left the identifier in
            // the source text, so the parser saw an unknown name where
            // the macro use was: the modelled C++ headers spell their
            // C++98 exception specification as an empty macro, and every
            // `size() const MACRO;` became a syntax error.
            String name = tail.trim();
            if (!isValidMacroName(name)) return null;
            return new ObjectLike(name, "");
        }
        if (sp == 0) return null;
        String name = tail.substring(0, sp).trim();
        // Function-like macros: the name is IMMEDIATELY followed
        // by '(' (no whitespace between). The end-of-name check
        // {@code name.endsWith("(")} covers {@code #define FOO(x)}
        // (no space). For the object-like case {@code #define B
        // (A + 1)} there IS a space between name and the
        // parenthesised body, so the first char after the name
        // (not after the first space) is ' ' - not '('. This is
        // the distinction: object-like always has whitespace
        // between name and body; function-like has none.
        if (sp < tail.length() && tail.charAt(sp) == '(') return null;
        if (!isValidMacroName(name)) return null;
        String body = tail.substring(sp + 1).trim();
        return new ObjectLike(name, body);
    }

    /**
     * Extracts function-like macros from source.
     *
     * <p>Rules:
     * <ol>
     *   <li>Find {@code #define} lines where the macro name is immediately
     *       followed by {@code (}.</li>
     *   <li>Use {@code \} continuation to join the body.</li>
     *   <li>Parse the parameter list (comma-separated, recognizing
     *       {@code ...} variadic).</li>
     *   <li>Detect {@code #} / {@code ##} to mark complex.</li>
     * </ol>
     */
    public List<FunctionLikeMacro> parseFunctionLike(String source) {
        if (source == null || source.isEmpty()) return new ArrayList<>();
        // Step 1: get all #define logical lines (reuse joinDefineLines)
        List<String> logical = joinDefineLines(source);
        List<FunctionLikeMacro> out = new ArrayList<>();
        for (String line : logical) {
            FunctionLikeMacro m = tryParseFunctionLike(line);
            if (m != null) out.add(m);
        }
        return out;
    }

    private FunctionLikeMacro tryParseFunctionLike(String joined) {
        String t = joined.trim();
        if (!t.startsWith("#define")) return null;
        String tail = t.substring("#define".length()).trim();
        // Function-like requires {@code (} IMMEDIATELY after
        // the name (no whitespace). {@code #define B (A + 1)}
        // is therefore NOT function-like — the {@code (}
        // belongs to the body. The check is: the char at
        // {@code parenStart - 1} (if any) must be a name char
        // (letter / digit / underscore), not whitespace. A
        // single-character name is also accepted: the {@code (}
        // is at index 0 and there's no preceding char.
        int parenStart = findUnquotedChar(tail, '(');
        if (parenStart <= 0) return null;
        if (parenStart > 0 && Character.isWhitespace(tail.charAt(parenStart - 1))) {
            return null;
        }
        String name = tail.substring(0, parenStart).trim();
        if (!isValidMacroName(name)) return null;
        int closeParen = findMatchingParen(tail, parenStart);
        if (closeParen < 0) return null;
        String paramList = tail.substring(parenStart + 1, closeParen).trim();
        String body = tail.substring(closeParen + 1).trim();
        // = sign before the body (CDT form "#define NAME(args)=body") is allowed
        if (body.startsWith("=")) body = body.substring(1).trim();
        // parse parameters
        List<String> params = new ArrayList<>();
        boolean variadic = false;
        if (!paramList.isEmpty()) {
            for (String p : paramList.split(",")) {
                String pt = p.trim();
                if (pt.isEmpty()) continue;
                if (pt.equals("...") || pt.equals("__VA_ARGS__")) {
                    variadic = true;
                    continue;
                }
                params.add(pt);
            }
        }
        // detect complex macros
        boolean complex = body.contains("##") || containsHashParam(body, params);
        return new FunctionLikeMacro(name, params, body, variadic, complex);
    }

    /**
     * Merges the results of {@link #parseObjectLike} +
     * {@link #parseFunctionLike} into a {@code Map<String, String>} for
     * CDT ScannerInfo.
     *
     * <p>Note: CDT's map format
     * <ul>
     *   <li>object-like: key=NAME, value=body</li>
     *   <li>function-like: key=NAME(p1, p2, ...), value=body</li>
     * </ul>
     *
     * <p>The base Map supplied by the caller (compiler builtin macros) is
     * copied; subsequent entries do not overwrite existing keys (to avoid
     * conflicting with builtins, unless {@code overwrite==true}).
     */
    public Map<String, String> toScannerInfo(
            String source,
            Map<String, String> baseMacros,
            boolean overwrite) {
        Map<String, String> out = new java.util.LinkedHashMap<>(baseMacros);
        if (source == null || source.isEmpty()) return out;
        for (ObjectLike ol : parseObjectLike(source)) {
            if (overwrite || !out.containsKey(ol.name())) {
                out.put(ol.name(), ol.body);
            }
        }
        for (FunctionLikeMacro fm : parseFunctionLike(source)) {
            if (fm.isComplex()) continue;
            String key = fm.parameters().isEmpty()
                    ? fm.name() + "()"
                    : fm.name() + "(" + String.join(", ", fm.parameters()) + ")"
                            + (fm.isVariadic() ? ", ..." : "");
            if (overwrite || !out.containsKey(key)) {
                out.put(key, fm.body());
            }
        }
        return out;
    }

    // ---------- helpers ----------

    private static boolean containsHashParam(String body, List<String> params) {
        for (String p : params) {
            // Find '#' followed by 'param' (whitespace allowed)
            int idx = 0;
            while ((idx = body.indexOf('#', idx)) >= 0) {
                if (idx + 1 < body.length()) {
                    String after = body.substring(idx + 1).trim();
                    if (after.startsWith(p + ")")
                            || after.startsWith(p + ",")
                            || after.startsWith(p + " ")
                            || after.equals(p)) {
                        return true;
                    }
                }
                idx++;
            }
        }
        return false;
    }

    private static int countOpenCloserDelta(String s) {
        int delta = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '(') delta++;
            else if (c == ')') delta--;
        }
        return delta;
    }

    private static int findUnquotedChar(String s, char target) {
        boolean inStr = false, inCh = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' && !inCh) inStr = !inStr;
            else if (c == '\'' && !inStr) inCh = !inCh;
            else if (!inStr && !inCh && c == target) return i;
        }
        return -1;
    }

    private static int findMatchingParen(String s, int openIdx) {
        int depth = 0;
        for (int i = openIdx; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '(') depth++;
            else if (c == ')') {
                depth--;
                if (depth == 0) return i;
            }
        }
        return -1;
    }

    private static int indexOfUnquotedSpace(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (Character.isWhitespace(s.charAt(i))) return i;
        }
        return -1;
    }

    private static boolean isValidMacroName(String s) {
        if (s == null || s.isEmpty()) return false;
        char first = s.charAt(0);
        if (!(Character.isLetter(first) || first == '_')) return false;
        for (int i = 1; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!(Character.isLetterOrDigit(c) || c == '_')) return false;
        }
        return true;
    }
}
