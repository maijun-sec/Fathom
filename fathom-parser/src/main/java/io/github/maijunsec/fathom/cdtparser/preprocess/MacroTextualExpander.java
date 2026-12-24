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

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * R85: Textual macro expander that runs BEFORE Eclipse CDT sees
 * the source. CDT's in-memory preprocessor is known to be unreliable
 * for function-like macros in some configurations (see
 * {@code MacroAugmentedParserTest.functionLikeMacroDoesNotCrash}
 * — its comment explicitly says "in CDT in-memory mode, function-like
 * macro expansion is unstable"). R85 fills the gap by doing the
 * expansion ourselves.
 *
 * <h3>Scope (v1)</h3>
 *
 * <p>Supports:
 * <ul>
 *   <li><b>Object-like</b> macros: {@code #define NAME body} — the
 *       bare identifier {@code NAME} is replaced by the body text.</li>
 *   <li><b>Function-like</b> macros: {@code #define NAME(p1, p2, ...)
 *       body} — a call {@code NAME(arg1, arg2, ...)} is replaced
 *       by the body with each parameter textually substituted by
 *       the corresponding argument.</li>
 *   <li><b>Variadic</b> macros: {@code #define NAME(...) body} with
 *       {@code __VA_ARGS__} in the body, expanded to the comma-joined
 *       argument list.</li>
 *   <li><b>Nested</b> expansion: after substituting a macro, the
 *       resulting text is re-scanned for further macro uses
 *       (depth-bounded, default 8 iterations to prevent infinite
 *       recursion on self-referential macros).</li>
 * </ul>
 *
 * <h3>Scope (deferred / out of scope for v1)</h3>
 *
 * <p>These features are NOT supported in v1 and the corresponding
 * macro is left unexpanded (the source falls through with the
 * bare macro call, which CDT may or may not handle):
 * <ul>
 *   <li><b>Stringification</b> ({@code #param} → {@code "param"}) —
 *       requires a dedicated pass that turns the literal text into
 *       a string at expansion time. Not implemented; macros using
 *       {@code #param} are skipped.</li>
 *   <li><b>Token-pasting</b> ({@code a ## b} → {@code ab}) — the
 *       resulting concatenated token may not be a valid C identifier
 *       in source form (e.g. {@code a##b} is a single token but
 *       {@code ab} with no separator is two tokens). Not
 *       implemented; macros using {@code ##} are skipped.</li>
 *   <li><b>Macro arguments with commas inside parens</b>: the
 *       v1 argument parser uses a simple depth counter that
 *       correctly handles {@code f(g(x,y), z)} but not arbitrary
 *       preprocessor-token-edge cases like comments or string
 *       literals with embedded parens. For Juliet-style source
 *       this is sufficient.</li>
 * </ul>
 *
 * <h3>R130: preprocessor conditional evaluation</h3>
 *
 * <p>R130 extends the expander to actually evaluate the
 * {@code #if} / {@code #ifdef} / {@code #ifndef} / {@code #elif} /
 * {@code #else} / {@code #endif} conditional family and drop
 * inactive branches from the output. Before R130, both branches'
 * {@code #define} lines were collected, and the last one in source
 * order won (the "Juliet-Linux" lucky case for
 * {@code #ifdef _WIN32}). R130 walks a {@code BranchState} stack
 * to determine which branch is active, then drops everything else.
 *
 * <p>Closing the Windows build path was the original R127 follow-up
 * motivation: with R130, a hypothetical Windows Juliet corpus
 * ({@code _WIN32} defined) would correctly use the
 * {@code #ifdef _WIN32} branch's {@code #define PUTS _putws}.
 * Linux corpus still works because the {@code #else} branch is
 * selected and its {@code #define PUTS puts} is the one in the
 * active-branch {@code defs} map.</p>
 *
 * <h3>How it fits in the pipeline</h3>
 *
 * <pre>
 *   user source
 *     ↓
 *   MacroTextualExpander.expand (this class)
 *     ↓
 *   #define lines stripped; macro uses replaced inline
 *     ↓
 *   CDT parser (sees only the expanded form, no function-like
 *                macro gymnastics)
 * </pre>
 *
 * <p>The expander is deliberately independent of
 * {@link MacroExpander}, which is a parser (it only
 * reads the {@code #define} declarations). The expander
 * uses the same underlying parsing logic but adds the
 * walk-and-substitute engine.</p>
 */
public final class MacroTextualExpander {

    /** Result of expansion: the rewritten source plus the set of
     *  macro names that were successfully expanded (for
     *  diagnostics). */
    public record Result(String source, java.util.Set<String> expanded) {}

    /** Token kinds for the lexical scanner. */
    private enum TKind { IDENT, NUMBER, STRING, CHAR, LPAREN, RPAREN,
                         COMMA, NEWLINE, OTHER }

    /** A single lexical token. {@code text} holds the original
     *  source text including the leading and trailing trivia for
     *  IDENT and NUMBER; for punctuation, it is the literal
     *  character(s). */
    private record Tok(TKind kind, String text) {
        @Override public String toString() { return kind + "(" + text + ")"; }
    }

    /**
     * R130: per-frame state for the {@code #if / #elif / #else}
     * nesting stack. {@code cur} is whether the CURRENT branch
     * (this {@code #if}, the latest {@code #elif}, or the
     * {@code #else}) is active; {@code any} is whether ANY branch
     * in this if-chain has been taken so far — used to determine
     * whether a subsequent {@code #elif} / {@code #else} should
     * be active (no, if any earlier branch was taken; yes, if no
     * earlier branch was taken and the new branch's condition
     * holds).
     */
    private record BranchState(boolean cur, boolean any) {}

    /** Iteration cap for nested expansion. A macro that
     *  self-references (recursion) would otherwise run forever;
     *  v1 aborts after this many passes. */
    private static final int MAX_PASSES = 8;

    /** Macro name: invalid for C identifiers (used in tests
     *  to skip in-edge cases). */
    private static final Pattern C_IDENT = Pattern.compile("[A-Za-z_][A-Za-z_0-9]*");

    public MacroTextualExpander() {}

    /**
     * R86: expands macros from BOTH the source's {@code #define} lines
     * AND a {@code ScannerInfo}-style map (e.g. user-supplied macros
     * like {@code INT_MAX} or anything passed via {@code putMacro}).
     *
     * <p>This is the canonical entry point for CDT's call sites
     * (e.g. {@code CdtParseUtil}, {@code CdtProjectParser}): it
     * pre-expands all macros so CDT's in-memory preprocessor never has
     * to handle function-like macros (which it does unreliably).</p>
     *
     * <p>Key format in the {@code scannerInfoMacros} map:
     * <ul>
     *   <li>Object-like: {@code "NAME" -> "body"}</li>
     *   <li>Function-like: {@code "NAME(p1, p2, ...)" -> "body"}</li>
     *   <li>Function-like with variadic:
     *       {@code "NAME(p1, p2, ...)" -> "body"} where the
     *       last {@code ...} indicates variadic args</li>
     * </ul>
     *
     * <p>User-supplied macros in {@code scannerInfoMacros} take
     * precedence over {@code #define}s in the source (this matches
     * CDT's own semantics where the map entries override source).</p>
     */
    public Result expand(String source, Map<String, String> scannerInfoMacros) {
        if (source == null || source.isEmpty()) {
            return new Result(source == null ? "" : source, java.util.Set.of());
        }
        // R618: the macros that are visible to a conditional directive are
        // the ones that were defined BEFORE it - the C preprocessor
        // processes directives in order, it does not scan the whole file
        // for #defines first.
        //
        // The old behaviour (collect every #define in the file, then
        // evaluate the conditionals against that set) was wrong, and the
        // include guard is the proof: in
        //
        //   #ifndef GUARD_H
        //   #define GUARD_H
        //   ... body ...
        //   #endif
        //
        // the guard's own #define made `#ifndef GUARD_H` false, so the
        // whole file body was dropped.  Every file with an include guard
        // lost its content.
        //
        // Only the ScannerInfo entries are "predefined" - they are
        // visible everywhere, exactly like the compiler's own -mode
        // macros.  The source's own #defines are added by
        // evaluateAndStripConditionals as it walks the file.
        Set<String> predefined = new java.util.LinkedHashSet<>();
        if (scannerInfoMacros != null && !scannerInfoMacros.isEmpty()) {
            predefined.addAll(scannerInfoMacros.keySet());
        }
        // R130: evaluate #if / #ifdef / #ifndef / #elif / #else /
        // #endif and drop inactive branches. Done on the ORIGINAL
        // source (with #define lines still in place) so that the
        // next phase can re-parse #defines from the active-branch
        // source and get a correct active-only `defs` map.
        // Without this, the previous behaviour of "let the last
        // #define in source order win" gave the WRONG answer for
        // source like:
        //   #ifdef A
        //   #define X 1
        //   #else
        //   #define X 2
        //   #endif
        // where A=true — the C preprocessor uses X=1 but the
        // textual expander was using X=2 (because the second
        // #define won the map overwrite).
        //
        // R130 perf / compat: the source has to actually contain a
        // conditional directive for evaluation to matter. When the
        // source has no #if / #ifdef / #ifndef (e.g. plain user
        // code with only object-like #defines, or no #defines at
        // all), we skip the evaluation entirely. This preserves
        // the pre-R130 fast path where the source is returned
        // verbatim (no tokenize + reconstruct, which can subtly
        // change whitespace around multi-char operators like
        // {@code i++}). The check is a single regex over the
        // source string — much cheaper than a full tokenize pass.
        boolean hasConditionals = containsConditionalDirective(source);
        String sourceForExpansion;
        if (hasConditionals) {
            sourceForExpansion = evaluateAndStripConditionals(source, predefined);
        } else {
            // No conditionals to evaluate; the pre-R130 fast path
            // returns the source unchanged (its #define lines get
            // stripped by stripDefineLines below, but the rest of
            // the source is preserved byte-for-byte). This
            // matters for tests like R112 (e.g. {@code i++}
            // round-trip) and for the {@code int x = 42 ;}
            // signature assertion in the R86 suite.
            sourceForExpansion = source;
        }
        // Phase 1b: parse #defines (active-branch if conditionals
        // were evaluated, else from the original source).
        MacroExpander me2 = new MacroExpander();
        List<MacroExpander.ObjectLike> activeObjects =
                me2.parseObjectLike(sourceForExpansion);
        List<FunctionLikeMacro> activeFunctions =
                me2.parseFunctionLike(sourceForExpansion);
        // Build a name → definition map. Source-defined first,
        // then ScannerInfo overrides (later-defined wins).
        Map<String, Object> defs = new LinkedHashMap<>();
        for (MacroExpander.ObjectLike ol : activeObjects) {
            defs.put(ol.name(), ol);
        }
        for (FunctionLikeMacro fm : activeFunctions) {
            if (fm.isComplex()) continue;
            defs.put(fm.name(), fm);
        }
        // R86: also seed the defs map with ScannerInfo entries.
        if (scannerInfoMacros != null && !scannerInfoMacros.isEmpty()) {
            for (Map.Entry<String, String> e : scannerInfoMacros.entrySet()) {
                Object parsed = parseScannerInfoEntry(e.getKey(), e.getValue());
                if (parsed != null) {
                    defs.put(extractName(parsed), parsed);
                }
            }
        }
        if (defs.isEmpty()) {
            // No #defines in the source AND no ScannerInfo macros.
            // The R86 fast path returns the source unchanged. If
            // we evaluated conditionals above, return the
            // (potentially-shrunk) conditional-stripped source so
            // CDT doesn't see #endif of an already-resolved
            // branch.
            return new Result(hasConditionals
                            ? stripDefineLines(sourceForExpansion)
                            : source,
                    java.util.Set.of());
        }
        // Phase 2: strip the #define lines. We keep the rest
        // verbatim (line numbers / locations are preserved within
        // each line for non-#define lines).
        String stripped = stripDefineLines(sourceForExpansion);
        // Phase 3: tokenize the stripped source.
        List<Tok> tokens = tokenize(stripped);
        // Phase 4: re-scan tokens, expanding macro uses. Repeat
        // up to MAX_PASSES times to handle nested expansion.
        // (R86 fix: recompute the skipExpansion array every pass
        // because the token list may grow when we replace an
        // identifier with the body of a multi-token macro — the
        // precomputed length no longer matches.)
        java.util.Set<String> expanded = new java.util.LinkedHashSet<>();
        for (int pass = 0; pass < MAX_PASSES; pass++) {
            // Re-mark conditional tokens for the current token list
            // (length may differ from the original after macro
            // bodies are inserted in earlier passes). Also handles
            // newly inserted `#if` lines that may come from an
            // earlier-pass substitution.
            boolean[] skip = markConditionalTokens(tokens);
            List<Tok> out = new ArrayList<>();
            int prevSize = -1;
            for (int i = 0; i < tokens.size(); i++) {
                Tok t = tokens.get(i);
                if (t.kind == TKind.IDENT && !skip[i]
                        && defs.containsKey(t.text)) {
                    Object def = defs.get(t.text);
                    if (def instanceof MacroExpander.ObjectLike ol) {
                        // Re-insert the body as fresh tokens.
                        // The body may itself contain macro
                        // uses; re-expansion is handled by the
                        // outer pass loop.
                        out.addAll(tokenize(ol.body()));
                        expanded.add(ol.name());
                    } else if (def instanceof FunctionLikeMacro fm) {
                        // Look ahead for '(' to decide call vs
                        // bare use. {@code FOO} (without parens)
                        // is not a valid use of a function-like
                        // macro; leave the identifier alone.
                        if (i + 1 < tokens.size()
                                && tokens.get(i + 1).kind == TKind.LPAREN) {
                            // Parse the argument list. We use a
                            // simple paren-depth counter that
                            // handles nested parens (and skips
                            // over strings / chars / line
                            // comments) so {@code f(g(x), y)} is
                            // parsed as 2 args not 3.
                            ArgParseResult argRes =
                                    parseArgs(tokens, i + 1);
                            if (argRes == null) {
                                // Could not parse the call;
                                // leave as-is.
                                out.add(t);
                                continue;
                            }
                            // Substitute parameters.
                            String body = substitute(
                                    fm.body(), fm.parameters(),
                                    fm.isVariadic(), argRes.args);
                            out.addAll(tokenize(body));
                            expanded.add(fm.name());
                            i = argRes.endIdx - 1; // for-loop will ++
                        } else {
                            // No following paren: not a
                            // function-like invocation; leave
                            // alone.
                            out.add(t);
                        }
                    } else {
                        // Defs map has an entry we don't recognize.
                        // Should not happen; just leave the
                        // identifier alone.
                        out.add(t);
                    }
                } else {
                    out.add(t);
                }
            }
            if (out.size() == prevSize) {
                // No further expansion occurred.
                tokens = out;
                break;
            }
            prevSize = tokens.size();
            tokens = out;
        }
        // Phase 5: reconstruct the source from tokens.
        return new Result(reconstruct(tokens), expanded);
    }

    /**
     * Expands only the source's {@code #define} macros. Backward
     * compat alias for {@link #expand(String, Map)} with an empty
     * ScannerInfo map. Does not touch user-supplied macros.
     */
    public Result expand(String source) {
        return expand(source, java.util.Map.of());
    }

    /**
     * R86: parses a single {@code ScannerInfo}-style map entry into
     * a {@link MacroExpander.ObjectLike} or {@link FunctionLikeMacro}.
     *
     * <p>Map key format:
     * <ul>
     *   <li>Object-like: {@code "NAME"}</li>
     *   <li>Function-like: {@code "NAME(p1, p2, ...)"} — parens must
     *       be present for function-like; empty {@code "()"} is
     *       also valid (parameter-less function-like macro).</li>
     * </ul>
     *
     * <p>Returns {@code null} if the entry cannot be parsed (caller
     * silently skips it).</p>
     */
    private static Object parseScannerInfoEntry(String key, String body) {
        if (key == null || key.isEmpty() || body == null) return null;
        int parenStart = key.indexOf('(');
        if (parenStart < 0) {
            // Object-like: NAME -> body
            if (!isValidIdent(key)) return null;
            return new MacroExpander.ObjectLike(key, body);
        }
        // Function-like: NAME(p1, p2, ...)=body
        if (!key.endsWith(")")) return null;
        String name = key.substring(0, parenStart);
        if (!isValidIdent(name)) return null;
        String paramList = key.substring(parenStart + 1, key.length() - 1).trim();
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
        // Strip a leading "=" from the body if present (CDT
        // ScannerInfo form is "NAME(...)=body" but we already
        // split the key off; the value may keep the "=" prefix).
        String b = body.trim();
        if (b.startsWith("=")) b = b.substring(1).trim();
        // Detect complex macros (stringification / token-pasting);
        // skip them — the textual expander doesn't handle those.
        boolean complex = b.contains("##") || containsHashParam(b, params);
        return new FunctionLikeMacro(name, params, b, variadic, complex);
    }

    private static boolean isValidIdent(String s) {
        if (s == null || s.isEmpty()) return false;
        char first = s.charAt(0);
        if (!(Character.isLetter(first) || first == '_')) return false;
        for (int i = 1; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!(Character.isLetterOrDigit(c) || c == '_')) return false;
        }
        return true;
    }

    private static String extractName(Object parsed) {
        if (parsed instanceof MacroExpander.ObjectLike ol) return ol.name();
        if (parsed instanceof FunctionLikeMacro fm) return fm.name();
        return "";
    }

    private static boolean containsHashParam(String body, List<String> params) {
        for (String p : params) {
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

    // ---------- R130: preprocessor conditional evaluation ----------

    /**
     * R130 perf guard: returns true if {@code source} contains at
     * least one preprocessor conditional directive
     * ({@code #if}, {@code #ifdef}, {@code #ifndef}) at the start
     * of a line. Used to short-circuit the conditional-evaluation
     * pipeline when the source has no conditionals (the common
     * case for R112 round-trip and R86 single-#define tests).
     *
     * <p>The regex is intentionally narrow: it matches
     * {@code \s*#\s*(if|ifdef|ifndef)\b} at the start of a line,
     * allowing leading whitespace per the C standard. The
     * alternative is to always tokenize and walk; that's
     * significantly more expensive for the common no-conditional
     * case (most Juliet C files do not use #if for their core
     * logic, only the wchar_t_ family does, and even there the
     * check is the difference between 5 ms and 50 ms per file on
     * large corpora).
     */
    private static final Pattern CONDITIONAL_DIRECTIVE_RE =
            Pattern.compile("(^|\\R)[ \\t]*#[ \\t]*(if|ifdef|ifndef)\\b");

    private static boolean containsConditionalDirective(String source) {
        if (source == null || source.isEmpty()) return false;
        return CONDITIONAL_DIRECTIVE_RE.matcher(source).find();
    }

    /**
     * R130: evaluates {@code #if} / {@code #ifdef} / {@code #ifndef} /
     * {@code #elif} / {@code #else} / {@code #endif} conditionals and
     * returns the source with inactive branches removed. The
     * directive lines themselves ({@code #if}, {@code #elif},
     * {@code #else}, {@code #endif}) are also removed; other
     * directives like {@code #include} are kept in the active branch
     * (so the next phase, {@link #stripDefineLines} + tokenize, sees
     * the same {@code #include} layout as CDT's preprocessor would).
     *
     * <p>Called after the first {@link MacroExpander#parseObjectLike}
     * pass (so the {@code definedMacros} set is populated) but
     * BEFORE the {@code #define} lines are stripped (so a follow-up
     * re-parse of {@code #define}s from the active-branch source
     * yields the correct active-only {@code defs} map).
     *
     * <p>Supported condition expressions (v1):
     * <ul>
     *   <li>{@code #ifdef NAME} - true iff NAME is in
     *       {@code definedMacros}</li>
     *   <li>{@code #ifndef NAME} - true iff NAME is NOT in
     *       {@code definedMacros}</li>
     *   <li>{@code #if defined(NAME)} - same as {@code #ifdef}</li>
     *   <li>{@code #if !defined(NAME)} - same as {@code #ifndef}</li>
     *   <li>{@code #if defined NAME} - GCC extension (no parens)</li>
     *   <li>{@code #if 0}, {@code #if 1} - integer constants
     *       (decimal / octal / hex supported; suffix
     *       {@code L U l u F f} tolerated)</li>
     *   <li>{@code #if MACRO} - 1 if MACRO is in
     *       {@code definedMacros}, 0 otherwise. (For a more
     *       accurate value-of-the-macro evaluation, see the
     *       followup R131+ candidate; for Juliet / most real
     *       code this is sufficient.)</li>
     *   <li>{@code &&}, {@code ||}, {@code !}, parens</li>
     * </ul>
     *
     * <p>Out of scope for v1 (treated as 0 or unsupported):
     * <ul>
     *   <li>Relational operators ({@code <}, {@code >},
     *       {@code <=}, {@code >=}, {@code ==}, {@code !=})</li>
     *   <li>Bitwise / arithmetic operators ({@code +}, {@code -},
     *       {@code *}, {@code /}, {@code %}, {@code &},
     *       {@code |}, {@code ^}, {@code <<}, {@code >>})</li>
     *   <li>Line continuations ({@code \}) inside {@code #if}
     *       expressions - the parser stops at the first
     *       NEWLINE token, same as the existing
     *       {@code MacroExpander} limitation</li>
     * </ul>
     */
    private static String evaluateAndStripConditionals(
            String source, Set<String> definedMacros) {
        if (source == null || source.isEmpty()) {
            return source == null ? "" : source;
        }
        List<Tok> tokens = tokenize(source);
        if (tokens.isEmpty()) return source;
        boolean[] active = new boolean[tokens.size()];
        Arrays.fill(active, true);
        Deque<BranchState> stack = new ArrayDeque<>();
        // R618: the set of macros that are visible at the current point
        // of the file.  It starts out as the predefined ones (the
        // ScannerInfo entries, which stand for the compiler's own -D
        // flags) and grows as the walk meets an active #define.  The C
        // preprocessor evaluates a conditional against the macros that
        // were defined *before* it - never against the whole file.
        Set<String> definedSoFar = new java.util.LinkedHashSet<>(definedMacros);
        int i = 0;
        while (i < tokens.size()) {
            Tok t = tokens.get(i);
            if (isDirectiveStart(tokens, i)) {
                int j = i + 1;
                // Skip blank lines between `#` and the directive
                // name (rare but legal in C99).
                while (j < tokens.size() && tokens.get(j).kind == TKind.NEWLINE) j++;
                if (j < tokens.size() && tokens.get(j).kind == TKind.IDENT) {
                    String directive = tokens.get(j).text;
                    int lineEnd = j + 1;
                    while (lineEnd < tokens.size()
                            && tokens.get(lineEnd).kind != TKind.NEWLINE) {
                        lineEnd++;
                    }
                    int directiveEnd = lineEnd;
                    if (directiveEnd < tokens.size()
                            && tokens.get(directiveEnd).kind == TKind.NEWLINE) {
                        directiveEnd++;
                    }
                    boolean isConditional = "if".equals(directive)
                            || "ifdef".equals(directive)
                            || "ifndef".equals(directive)
                            || "elif".equals(directive)
                            || "else".equals(directive)
                            || "endif".equals(directive);
                    if (isConditional) {
                        // Mark the entire directive line as
                        // inactive (we drop it from the output).
                        for (int m = i; m < directiveEnd
                                && m < active.length; m++) {
                            active[m] = false;
                        }
                        // The new frame's "cur" is the parent's
                        // current-active state AND'd with this
                        // branch's condition result. If the
                        // parent is inactive, we don't bother
                        // evaluating the condition (the entire
                        // sub-tree is unreachable).
                        boolean parentActive = stack.isEmpty()
                                || stack.peek().cur();
                        if ("ifdef".equals(directive)
                                || "ifndef".equals(directive)) {
                            String name = findIdentInRange(
                                    tokens, j + 1, lineEnd);
                            boolean isDef = "ifdef".equals(directive);
                            boolean cond = (name != null)
                                    && (definedSoFar.contains(name) == isDef);
                            boolean eff = parentActive && cond;
                            stack.push(new BranchState(eff, eff));
                        } else if ("if".equals(directive)) {
                            boolean cond = evalIfExpr(tokens,
                                    j + 1, lineEnd, definedSoFar);
                            boolean eff = parentActive && cond;
                            stack.push(new BranchState(eff, eff));
                        } else if ("elif".equals(directive)) {
                            if (!stack.isEmpty()) {
                                BranchState top = stack.pop();
                                if (top.any()) {
                                    // Some earlier branch in this
                                    // if-chain was already taken;
                                    // the elif is unreachable.
                                    stack.push(new BranchState(false, true));
                                } else {
                                    // No earlier branch was
                                    // taken; the elif's active
                                    // state is determined by
                                    // its own condition. Note
                                    // that we do NOT and with
                                    // parentActive here: the
                                    // outer's `cur` is the
                                    // outer's current-branch
                                    // status (the #if's
                                    // true/false branch), and
                                    // the #elif is an
                                    // ALTERNATIVE to the #if,
                                    // not a nested block under
                                    // it. The outer's
                                    // `any` already encodes
                                    // "did the outer's earlier
                                    // branches cover this
                                    // alternative?", which is
                                    // false here, so the
                                    // alternative (the #elif)
                                    // gets evaluated on its
                                    // own merit.
                                    boolean cond = evalIfExpr(tokens,
                                            j + 1, lineEnd, definedSoFar);
                                    stack.push(new BranchState(cond, cond));
                                }
                            }
                        } else if ("else".equals(directive)) {
                            if (!stack.isEmpty()) {
                                BranchState top = stack.pop();
                                if (top.any()) {
                                    // Some earlier branch was
                                    // taken; else is unreachable.
                                    stack.push(new BranchState(false, true));
                                } else {
                                    // No earlier branch was
                                    // taken; else is the active
                                    // branch. Same logic as
                                    // #elif above: else is an
                                    // alternative, not a
                                    // nested block.
                                    stack.push(new BranchState(true, true));
                                }
                            }
                        } else if ("endif".equals(directive)) {
                            if (!stack.isEmpty()) stack.pop();
                        }
                        i = directiveEnd;
                        continue;
                    }
                    // Other directives (#include, #pragma, #error,
                    // #warning, #undef, ...): keep in the active
                    // branch. Fall through to the "regular code"
                    // path below, which sets `active[i]` based on
                    // the current top of stack.
                    //
                    // R618: an active #define makes its name visible
                    // to the conditionals that follow it, and an
                    // active #undef takes it away again.  A #define
                    // inside an inactive branch is not a definition at
                    // all.
                    boolean branchActive = stack.isEmpty() || stack.peek().cur();
                    if ("define".equals(directive)) {
                        if (branchActive) {
                            String name = findIdentInRange(tokens, j + 1, lineEnd);
                            if (name != null) definedSoFar.add(name);
                        }
                    } else if ("undef".equals(directive)) {
                        if (branchActive) {
                            String name = findIdentInRange(tokens, j + 1, lineEnd);
                            if (name != null) definedSoFar.remove(name);
                        }
                    }
                }
            }
            // Regular code or non-conditional directive: active
            // iff the current branch is active.
            active[i] = stack.isEmpty() || stack.peek().cur();
            i++;
        }
        return reconstructActive(tokens, active);
    }

    /**
     * R130: returns true when token at {@code i} is a {@code #}
     * that starts a logical line (column 0, or immediately after
     * a NEWLINE token). Same column-0 detection rule as
     * {@link #markConditionalTokens}.
     */
    private static boolean isDirectiveStart(List<Tok> tokens, int i) {
        if (i >= tokens.size()) return false;
        Tok t = tokens.get(i);
        if (!"#".equals(t.text)) return false;
        return i == 0 || tokens.get(i - 1).kind == TKind.NEWLINE;
    }

    /**
     * R130: returns the first IDENT token in the half-open range
     * {@code [start, end)}, or {@code null} if none. Used to
     * pick the macro name out of {@code #ifdef NAME} /
     * {@code #ifndef NAME} lines.
     */
    private static String findIdentInRange(List<Tok> tokens,
                                           int start, int end) {
        for (int i = start; i < end; i++) {
            if (tokens.get(i).kind == TKind.IDENT) {
                return tokens.get(i).text;
            }
        }
        return null;
    }

    /**
     * R130: re-joins tokens whose {@code active[i]} flag is true
     * into a source string. Skips inactive tokens (the
     * inactive-branch code) AND directive lines (the
     * {@code #if}/{@code #elif}/{@code #else}/{@code #endif}
     * syntax itself, which has been resolved). Non-conditional
     * directives (e.g. {@code #include}) are kept because their
     * tokens remain marked active.
     */
    private static String reconstructActive(List<Tok> tokens,
                                            boolean[] active) {
        StringBuilder sb = new StringBuilder();
        Tok prev = null;
        for (int i = 0; i < tokens.size(); i++) {
            if (!active[i]) continue;
            Tok t = tokens.get(i);
            if (prev != null) {
                if (t.kind == TKind.NEWLINE) {
                    // No space before a newline.
                } else if (prev.kind == TKind.NEWLINE) {
                    // No space after a newline.
                } else if (!needsSpaceBetween(prev, t)) {
                    // No space needed.
                } else {
                    sb.append(' ');
                }
            }
            sb.append(t.text);
            prev = t;
        }
        return sb.toString();
    }

    /**
     * R130: recursive-descent parser for {@code #if} expression
     * bodies. Supports {@code ||} (lowest precedence), {@code &&},
     * unary {@code !}, parenthesised sub-expressions,
     * {@code defined(NAME)} / {@code defined NAME}, integer
     * constants, and bare identifiers (treated as "0 if not
     * defined, 1 if defined" per the C standard). Stops at the
     * first NEWLINE token or at {@code end} (whichever comes
     * first); multi-line {@code #if} expressions with
     * {@code \}-continuation are not supported in v1.
     */
    private static boolean evalIfExpr(List<Tok> tokens, int start, int end,
                                      Set<String> definedMacros) {
        int[] idx = { start };
        return evalOr(tokens, idx, end, definedMacros);
    }

    private static boolean evalOr(List<Tok> tokens, int[] idx, int end,
                                 Set<String> definedMacros) {
        boolean left = evalAnd(tokens, idx, end, definedMacros);
        while (idx[0] < end && "||".equals(tokens.get(idx[0]).text)) {
            idx[0]++;
            boolean right = evalAnd(tokens, idx, end, definedMacros);
            left = left || right;
        }
        return left;
    }

    private static boolean evalAnd(List<Tok> tokens, int[] idx, int end,
                                   Set<String> definedMacros) {
        boolean left = evalNot(tokens, idx, end, definedMacros);
        while (idx[0] < end && "&&".equals(tokens.get(idx[0]).text)) {
            idx[0]++;
            boolean right = evalNot(tokens, idx, end, definedMacros);
            left = left && right;
        }
        return left;
    }

    private static boolean evalNot(List<Tok> tokens, int[] idx, int end,
                                   Set<String> definedMacros) {
        if (idx[0] < end && "!".equals(tokens.get(idx[0]).text)) {
            idx[0]++;
            return !evalNot(tokens, idx, end, definedMacros);
        }
        return evalPrimary(tokens, idx, end, definedMacros);
    }

    private static boolean evalPrimary(List<Tok> tokens, int[] idx, int end,
                                        Set<String> definedMacros) {
        if (idx[0] >= end) return false;
        Tok t = tokens.get(idx[0]);
        if ("(".equals(t.text)) {
            idx[0]++;
            boolean v = evalOr(tokens, idx, end, definedMacros);
            if (idx[0] < end && ")".equals(tokens.get(idx[0]).text)) {
                idx[0]++;
            }
            return v;
        }
        if (t.kind == TKind.IDENT && "defined".equals(t.text)) {
            idx[0]++;
            if (idx[0] < end && "(".equals(tokens.get(idx[0]).text)) {
                idx[0]++;
                if (idx[0] < end
                        && tokens.get(idx[0]).kind == TKind.IDENT) {
                    String name = tokens.get(idx[0]).text;
                    idx[0]++;
                    if (idx[0] < end
                            && ")".equals(tokens.get(idx[0]).text)) {
                        idx[0]++;
                    }
                    return definedMacros.contains(name);
                }
                return false;
            }
            if (idx[0] < end && tokens.get(idx[0]).kind == TKind.IDENT) {
                // GCC extension: `defined NAME` (no parens)
                String name = tokens.get(idx[0]).text;
                idx[0]++;
                return definedMacros.contains(name);
            }
            return false;
        }
        if (t.kind == TKind.NUMBER) {
            idx[0]++;
            try {
                String txt = t.text.replaceAll("[LlUuFf].*$", "");
                if (txt.startsWith("0x") || txt.startsWith("0X")) {
                    return Long.parseUnsignedLong(txt.substring(2), 16) != 0;
                }
                if (txt.startsWith("0") && txt.length() > 1) {
                    return Long.parseUnsignedLong(txt.substring(1), 8) != 0;
                }
                return Long.parseLong(txt) != 0;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        if (t.kind == TKind.IDENT) {
            idx[0]++;
            // Undefined → 0 per the C standard. Defined but
            // non-numeric (e.g. `#define FOO puts`) → treat as
            // 1; a strict C implementation would say "undefined
            // behaviour" but for the Juliet corpus this is
            // never the deciding factor.
            return definedMacros.contains(t.text);
        }
        // Unrecognised token (e.g. a STRING or CHAR in a
        // #if expression, which is itself non-standard):
        // skip and return 0.
        idx[0]++;
        return false;
    }

    // ---------- strip #define lines ----------

    /** Removes {@code #define ...} lines from {@code source},
     *  preserving line breaks so source locations are intact
     *  (CDT only cares about line numbers; the line is empty
     *  after stripping, but its number is still there). */
    private static String stripDefineLines(String source) {
        String[] lines = source.split("\\R", -1);
        StringBuilder out = new StringBuilder();
        boolean inDefine = false;
        boolean expectingCont = false;
        for (int li = 0; li < lines.length; li++) {
            String raw = lines[li];
            String trimmed = raw.trim();
            if (!inDefine) {
                if (trimmed.startsWith("#define")) {
                    // Drop this line and emit a blank line so
                    // line numbers are preserved.
                    if (li > 0) out.append('\n');
                    inDefine = true;
                    expectingCont = trimmed.endsWith("\\")
                            || trimmed.endsWith("\\\\");
                } else {
                    if (li > 0) out.append('\n');
                    out.append(raw);
                }
                continue;
            }
            // In a #define (or its continuation).
            if (expectingCont) {
                if (trimmed.endsWith("\\") || trimmed.endsWith("\\\\")) {
                    // Continuation: still in the same macro.
                    // Drop the line.
                    out.append('\n');
                    // expectingCont stays true.
                } else {
                    // Last line of the macro.
                    out.append('\n');
                    inDefine = false;
                    expectingCont = false;
                }
            } else {
                // We saw a #define on the previous line and
                // expected it to have a continuation backslash,
                // but it didn't. The current line is a new
                // (unrelated) #define or ordinary code. Detect
                // which and drop the right thing.
                if (trimmed.startsWith("#define")) {
                    // New #define: drop the current line.
                    out.append('\n');
                    inDefine = true;
                    expectingCont = trimmed.endsWith("\\")
                            || trimmed.endsWith("\\\\");
                } else {
                    // Ordinary code line. The previous #define
                    // has been "consumed" — switch back to
                    // ordinary text mode and emit this line.
                    inDefine = false;
                    expectingCont = false;
                    out.append('\n');
                    out.append(raw);
                }
            }
        }
        return out.toString();
    }

    // ---------- argument list parsing ----------

    /** Result of {@link #parseArgs}: the list of raw-argument
     *  text and the index of the token AFTER the closing
     *  paren. */
    private static final class ArgParseResult {
        final List<String> args;
        final int endIdx;
        ArgParseResult(List<String> args, int endIdx) {
            this.args = args;
            this.endIdx = endIdx;
        }
    }

    /**
     * Parses the argument list starting at {@code tokens.get(startIdx)}
     * (which must be the opening {@code '('). The result is a
     * list of raw argument texts and the index of the token
     * after the matching {@code ')'}.
     *
     * <p>Algorithm:
     * <ol>
     *   <li>The opening {@code (} is consumed; the {@code cur}
     *       accumulator starts empty.</li>
     *   <li>A {@code (} <em>inside</em> the arg list (depth 2+)
     *       is part of the current argument (e.g.
     *       {@code MIN(f(x, y), z)} has 2 args; depth tracks
     *       nesting inside args).</li>
     *   <li>A {@code ,} at the OUTER depth splits args; the
     *       {@code cur} accumulator is reset (the comma itself
     *       is NOT appended to any arg).</li>
     *   <li>The matching {@code )} ends the arg list; the
     *       accumulator becomes the last arg.</li>
     * </ol>
     */
    private static ArgParseResult parseArgs(List<Tok> tokens, int startIdx) {
        if (startIdx >= tokens.size()
                || tokens.get(startIdx).kind != TKind.LPAREN) {
            return null;
        }
        // depth counts the OPEN parens we have seen past the
        // arg-list open. After consuming the opening "(", depth
        // is 0; on a "f(x, y)" arg, depth becomes 1 inside f,
        // and on the outer "," we're back to depth 0.
        int depth = 0;
        boolean pastOpen = false;
        List<String> args = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean inStr = false, inCh = false, inLineCmt = false, inBlkCmt = false;
        for (int i = startIdx; i < tokens.size(); i++) {
            Tok t = tokens.get(i);
            // R86 fix: handle LPAREN / RPAREN / COMMA at the token
            // level so multi-character tokens like `<<`, `>>`, `...`
            // are NOT mis-parsed as multiple parens. (The previous
            // char-level loop treated `<<` as two `<`, doubling the
            // paren depth and corrupting arg-list parsing.)
            if (t.kind == TKind.LPAREN) {
                if (!pastOpen) {
                    pastOpen = true;
                } else {
                    depth++;
                }
                continue;
            }
            if (t.kind == TKind.RPAREN) {
                if (!pastOpen) {
                    return new ArgParseResult(args, i + 1);
                }
                if (depth == 0) {
                    args.add(cur.toString().trim());
                    return new ArgParseResult(args, i + 1);
                }
                depth--;
                continue;
            }
            if (t.kind == TKind.COMMA && depth == 0) {
                args.add(cur.toString().trim());
                cur.setLength(0);
                continue;
            }
            for (int p = 0; p < t.text.length(); p++) {
                char c = t.text.charAt(p);
                if (inLineCmt) {
                    if (c == '\n') inLineCmt = false;
                    continue;
                }
                if (inBlkCmt) {
                    if (c == '*' && p + 1 < t.text.length()
                            && t.text.charAt(p + 1) == '/') {
                        inBlkCmt = false;
                        p++;
                    }
                    continue;
                }
                if (inStr) {
                    if (c == '\\' && p + 1 < t.text.length()) {
                        p++;
                        continue;
                    }
                    if (c == '"') inStr = false;
                    continue;
                }
                if (inCh) {
                    if (c == '\\' && p + 1 < t.text.length()) {
                        p++;
                        continue;
                    }
                    if (c == '\'') inCh = false;
                    continue;
                }
                if (c == '"') { inStr = true; continue; }
                if (c == '\'') { inCh = true; continue; }
                if (c == '/' && p + 1 < t.text.length()
                        && t.text.charAt(p + 1) == '/') {
                    inLineCmt = true;
                    p++;
                    continue;
                }
                if (c == '/' && p + 1 < t.text.length()
                        && t.text.charAt(p + 1) == '*') {
                    inBlkCmt = true;
                    p++;
                    continue;
                }
                if (c == '(') {
                    if (!pastOpen) {
                        // This is the arg-list open paren.
                        pastOpen = true;
                        // No lastWasSeparator here — the LPAREN
                        // token is processed as a structural
                        // delimiter and is NOT appended to cur.
                        // The next token (the first real arg)
                        // should be appended normally.
                        continue;
                    }
                    depth++;
                    continue;
                }
                if (c == ')') {
                    if (!pastOpen) {
                        // Empty arg list: "FOO()".
                        return new ArgParseResult(args, i + 1);
                    }
                    if (depth == 0) {
                        // End of arg list. The closing ")" does
                        // NOT belong to any arg.
                        args.add(cur.toString().trim());
                        return new ArgParseResult(args, i + 1);
                    }
                    depth--;
                    continue;
                }
                if (c == ',' && depth == 0) {
                    // Inside a string / char / comment, the `,`
                    // is part of the content; outside, it's the
                    // arg separator. (R86 fix: this branch is
                    // dead code — comma is now dispatched at the
                    // token level via TKind.COMMA at the top of
                    // the loop — but the char-level fallback is
                    // kept in case the dispatch above is ever
                    // bypassed for a token that does not get the
                    // COMMA kind. Note we do NOT set
                    // `lastWasSeparator` here any more; the flag
                    // was removed because it incorrectly caused
                    // the next real arg content (e.g. NUMBER
                    // `1` in `LOG("%d", 1, 2)`) to be skipped.)
                    args.add(cur.toString().trim());
                    cur.setLength(0);
                    continue;
                }
            }
            // The structural delimiters (LPAREN, RPAREN, COMMA)
            // are short-circuited at the top of the loop, so any
            // token reaching this point is a real arg-content
            // token (identifier, number, string, char, OTHER).
            // Append it to the current arg accumulator. (R86
            // fix: removed the previous `!lastWasSeparator`
            // guard — that flag was set by the COMMA branch in
            // the char loop, but it was over-eager: a NUMBER or
            // IDENT that follows a COMMA is a valid arg content
            // and must NOT be skipped. The old flag was a
            // workaround for a different (now-fixed) bug in the
            // char-level loop where separator tokens accidentally
            // appended their own text to the next arg.)
            boolean appendNow = pastOpen && t.kind != TKind.LPAREN;
            if (appendNow) {
                if (cur.length() > 0 && !endsWithSpace(cur)) {
                    cur.append(' ');
                }
                cur.append(t.text);
            }
        }
        // Unterminated arg list.
        return null;
    }

    private static boolean endsWithSpace(StringBuilder sb) {
        int n = sb.length();
        return n > 0 && Character.isWhitespace(sb.charAt(n - 1));
    }

    /**
     * Returns true when {@code at} points to the start of a logical
     * line — either position 0, or immediately after a newline
     * (allowing for horizontal whitespace in between, though
     * preprocessor directives are conventionally at column 0).
     * Used by the tokenizer to keep {@code #include} /
     * {@code #ifdef} / etc. lines opaque so the expander does not
     * mangle their arguments (e.g. {@code <wchar.h>}).
     */
    private static boolean atLineStart(String source, int at) {
        for (int j = at - 1; j >= 0; j--) {
            char c = source.charAt(j);
            if (c == '\n') return true;
            if (!Character.isWhitespace(c)) return false;
        }
        return true;
    }

    /**
     * R86 fix: returns a boolean array parallel to {@code tokens}
     * where {@code skipExpansion[i]} is true when {@code tokens.get(i)}
     * appears inside a preprocessor conditional line
     * ({@code #if}, {@code #ifdef}, {@code #ifndef}, {@code #elif}) or
     * inside an {@code #undef} line.
     * Tokens on those lines must NOT be replaced — replacing
     * {@code __cplusplus} inside {@code #if defined(__cplusplus)}
     * with {@code 201703L} corrupts the condition's meaning, and
     * similarly for {@code __has_include} / {@code __has_cpp_attribute}
     * / etc. which appear only in preprocessor conditions.
     *
     * <p>Note: {@code #define} lines have already been stripped in
     * {@link #stripDefineLines}, so they don't need to be skipped here.
     * The directive line starts with {@code #} (always at column 0
     * per the C standard; we accept leading whitespace too) and
     * the condition extends to the next {@code NEWLINE} token (or
     * to the end of the token list).</p>
     */
    private static boolean[] markConditionalTokens(List<Tok> tokens) {
        boolean[] skip = new boolean[tokens.size()];
        int i = 0;
        while (i < tokens.size()) {
            // Look for a '#' token that is at the start of a line.
            Tok t = tokens.get(i);
            if (t.text.equals("#")
                    && (i == 0 || tokens.get(i - 1).kind == TKind.NEWLINE)) {
                // Scan the rest of this line: directive name is the
                // first IDENT after the '#'.
                int j = i + 1;
                while (j < tokens.size() && tokens.get(j).kind == TKind.NEWLINE) j++;
                if (j < tokens.size() && tokens.get(j).kind == TKind.IDENT) {
                    String directive = tokens.get(j).text;
                    if ("if".equals(directive)
                            || "ifdef".equals(directive)
                            || "ifndef".equals(directive)
                            || "elif".equals(directive)
                            || "undef".equals(directive)) {
                        // Mark all tokens from i up to (but not
                        // including) the next NEWLINE as skip.
                        //
                        // R618: `#undef` belongs here too - the C
                        // standard does not macro-expand the operand
                        // of an #undef.  Expanding it produced a
                        // nameless `#undef`, which the parser then
                        // reported as "Macro definition malformed".
                        for (int k = i; k < tokens.size()
                                && tokens.get(k).kind != TKind.NEWLINE; k++) {
                            skip[k] = true;
                        }
                    }
                }
            }
            i++;
        }
        return skip;
    }

    /**
     * Substitutes each parameter with the corresponding
     * argument text inside {@code body}. Uses a token-aware
     * scan so parameter names inside other identifiers (e.g.
     * {@code x} inside {@code xy}) are NOT replaced.
     */
    private static String substitute(String body,
                                      List<String> params,
                                      boolean variadic,
                                      List<String> args) {
        if (body == null || body.isEmpty()) return "";
        if (params.isEmpty() && !variadic) {
            // Parameter-less function-like macro: just the body.
            return body;
        }
        // Tokenize the body, replace IDENTs that match a
        // parameter, and reconstruct.
        List<Tok> bodyToks = tokenize(body);
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < bodyToks.size(); i++) {
            Tok t = bodyToks.get(i);
            if (t.kind == TKind.IDENT) {
                int idx = params.indexOf(t.text);
                if (idx >= 0 && idx < args.size()) {
                    if (out.length() > 0 && !endsWithSpace(out)) {
                        out.append(' ');
                    }
                    out.append(args.get(idx));
                    continue;
                }
                if (variadic && "__VA_ARGS__".equals(t.text)) {
                    // Variadic args: join args[params.size()..]
                    // with commas.
                    if (out.length() > 0 && !endsWithSpace(out)) {
                        out.append(' ');
                    }
                    boolean first = true;
                    for (int j = params.size(); j < args.size(); j++) {
                        if (!first) out.append(", ");
                        out.append(args.get(j));
                        first = false;
                    }
                    continue;
                }
            }
            if (t.kind == TKind.IDENT
                    && variadic
                    && "VA_ARGS".equals(t.text)) {
                // gcc-style: __VA_ARGS__ may be spelled VA_ARGS
                // after stripping the underscore prefix by some
                // toolchains. Treat both as variadic marker.
                if (out.length() > 0 && !endsWithSpace(out)) {
                    out.append(' ');
                }
                boolean first = true;
                for (int j = params.size(); j < args.size(); j++) {
                    if (!first) out.append(", ");
                    out.append(args.get(j));
                    first = false;
                }
                continue;
            }
            // For non-IDENT tokens, append verbatim. We don't
            // add a leading space because the surrounding
            // tokens (LPAREN, RPAREN, COMMA, OTHER punct)
            // already establish the structure.
            out.append(t.text);
        }
        return out.toString();
    }

    // ---------- tokenizer ----------

    /** Tokenizes {@code source} into a flat list, skipping
     *  strings, char literals, and line / block comments.
     *  IDENT matches a C identifier; NUMBER matches an integer
     *  / float literal; LPAREN / RPAREN / COMMA are the obvious
     *  punctuation tokens. */
    private static List<Tok> tokenize(String source) {
        List<Tok> out = new ArrayList<>();
        int n = source.length();
        int i = 0;
        while (i < n) {
            char c = source.charAt(i);
            // Newline: R86 fix — preserve as a NEWLINE token so
            // preprocessor directives (#include, #ifndef, ...) and
            // line numbers survive the round-trip. Without this,
            // multi-line source collapses to a single line and CDT
            // can no longer parse preprocessor directives.
            if (c == '\n') {
                out.add(new Tok(TKind.NEWLINE, "\n"));
                i++;
                continue;
            }
            // Whitespace: skip.
            if (Character.isWhitespace(c)) { i++; continue; }
            // Line comment.
            if (c == '/' && i + 1 < n && source.charAt(i + 1) == '/') {
                while (i < n && source.charAt(i) != '\n') i++;
                continue;
            }
            // Block comment.
            if (c == '/' && i + 1 < n && source.charAt(i + 1) == '*') {
                i += 2;
                while (i + 1 < n
                        && !(source.charAt(i) == '*'
                             && source.charAt(i + 1) == '/')) i++;
                i += 2;
                continue;
            }
            // String literal.
            if (c == '"') {
                int start = i;
                i++;
                while (i < n && source.charAt(i) != '"') {
                    if (source.charAt(i) == '\\' && i + 1 < n) i++;
                    i++;
                }
                if (i < n) i++;
                out.add(new Tok(TKind.STRING, source.substring(start, i)));
                continue;
            }
            // Char literal.
            if (c == '\'') {
                int start = i;
                i++;
                while (i < n && source.charAt(i) != '\'') {
                    if (source.charAt(i) == '\\' && i + 1 < n) i++;
                    i++;
                }
                if (i < n) i++;
                out.add(new Tok(TKind.CHAR, source.substring(start, i)));
                continue;
            }
            // Identifier (and wide string prefix detection).
            // R127: peek ahead for a wide / UTF string prefix followed
            // by an opening `"`. Without this, the tokenizer
            // separately tokenizes `L` and `"string"` (or `u8`,
            // `u`, `U`) and the reconstruct step inserts a space,
            // turning the wide-string literal `L"string"` into
            // `L "string"`. That is a syntactic split — CDT sees
            // `L` as an unknown identifier, the enclosing
            // expression becomes a CPPASTProblemStatement, and the
            // call (e.g. `PUTS(L"string")` in Juliet's
            // wchar_t_puts_01 family) is dropped from the IR.
            // The fix is to consume the full L/u8/u/U prefix + "
            // + body + closing " as a single STRING token so the
            // reconstruct step preserves the original shape.
            if (Character.isLetter(c) || c == '_') {
                int start = i;
                while (i < n
                        && (Character.isLetterOrDigit(source.charAt(i))
                            || source.charAt(i) == '_')) i++;
                String id = source.substring(start, i);
                // Wide / UTF string literal? e.g. L"x", u8"x",
                // u"x", U"x". We only treat it as a string
                // literal if the next char is `"`; otherwise the
                // identifier stands on its own.
                if (("L".equals(id) || "u8".equals(id)
                        || "u".equals(id) || "U".equals(id))
                        && i < n && source.charAt(i) == '"') {
                    int sStart = start;
                    i++; // past opening "
                    while (i < n && source.charAt(i) != '"') {
                        if (source.charAt(i) == '\\' && i + 1 < n) i++;
                        i++;
                    }
                    if (i < n) i++; // past closing "
                    out.add(new Tok(TKind.STRING,
                            source.substring(sStart, i)));
                    continue;
                }
                // R429: a WIDE CHARACTER literal is one token as well.
                //
                // The wide STRING prefix above (R127) was fixed; the
                // wide CHARACTER prefix was not, so `L'x'` was tokenized
                // as the identifier `L` and the character literal `'x'`.
                // The reconstruct step then put a space between them -
                // `L 'x'` - which is a syntactic split: CDT sees an
                // unknown identifier followed by a stray character
                // literal, the enclosing statement becomes a
                // CPPASTProblemStatement, and the statement is DROPPED
                // from the IR.
                //
                // That is not a cosmetic difference.  A Juliet file
                // that defines a macro goes through this expander, and
                // the file that fills a wide buffer says
                //   wmemset(data, L'A', 100-1);
                //   data[100-1] = L'\0';
                // The first statement lost its whole call - the fill
                // that establishes the length of the string - and the
                // second one kept only the identifier `L`.  The engine
                // was left with the CAPACITY of the buffer and nothing
                // else, and a program that fits was measured against
                // the capacity.
                if (("L".equals(id) || "u".equals(id)
                        || "U".equals(id))
                        && i < n && source.charAt(i) == '\'') {
                    int sStart = start;
                    i++; // past opening '
                    while (i < n && source.charAt(i) != '\'') {
                        if (source.charAt(i) == '\\' && i + 1 < n) i++;
                        i++;
                    }
                    if (i < n) i++; // past closing '
                    out.add(new Tok(TKind.CHAR,
                            source.substring(sStart, i)));
                    continue;
                }
                if (C_IDENT.matcher(id).matches()) {
                    out.add(new Tok(TKind.IDENT, id));
                } else {
                    out.add(new Tok(TKind.OTHER, id));
                }
                continue;
            }
            // Digit (number literal).
            if (Character.isDigit(c)) {
                int start = i;
                while (i < n
                        && (Character.isLetterOrDigit(source.charAt(i))
                            || source.charAt(i) == '.'
                            || source.charAt(i) == 'x'
                            || source.charAt(i) == 'X'
                            || source.charAt(i) == 'u'
                            || source.charAt(i) == 'U'
                            || source.charAt(i) == 'l'
                            || source.charAt(i) == 'L'
                            || source.charAt(i) == 'f'
                            || source.charAt(i) == 'F'
                            || source.charAt(i) == '+'
                            || source.charAt(i) == '-')) i++;
                out.add(new Tok(TKind.NUMBER, source.substring(start, i)));
                continue;
            }
            // Punctuation.
            if (c == '(') { out.add(new Tok(TKind.LPAREN, "(")); i++; continue; }
            if (c == ')') { out.add(new Tok(TKind.RPAREN, ")")); i++; continue; }
            if (c == ',') { out.add(new Tok(TKind.COMMA, ",")); i++; continue; }
            // Multi-character operators (R86 fix): <<, >>, <=, >=,
            // ==, !=, &&, ||, +=, -=, *=, /=, %=, &=, |=, ^=, ->, ::, ...
            // Without this, a token stream containing `<<` is split
            // into two `<` tokens; reconstruct then inserts a space
            // between them, turning `1L << 0` into `1L < < 0` and
            // breaking CDT's parse. Same issue applies to the
            // variadic-args `...` marker in function declarations.
            //
            // R112: extend the multi-char operator set with
            // `++` and `--`. Pre-R112 the expander left
            // `i++` and `i--` as two adjacent `+` or `-`
            // tokens, which the reconstruct step glued
            // back together as `i + +` or `i - -` —
            // syntactically invalid C. CDT then produced
            // a CPPASTProblemStatement, dropping the
            // entire enclosing statement (most often a
            // for-loop) from the IR. This was the
            // dominant cause of the 1044 / 7,871
            // CWE-190/191/369 Juliet parse problems
            // before R112: every `for(i = 0; i < 1; i++)`
            // (the 17-family, postinc, predec patterns)
            // became an unhandled statement. The fix is
            // a 2-line addition to the existing
            // multi-char operator list.
            if (i + 1 < n) {
                char c1 = source.charAt(i + 1);
                if ((c == '<' && (c1 == '<' || c1 == '='))
                        || (c == '>' && (c1 == '>' || c1 == '='))
                        || (c == '=' && c1 == '=')
                        || (c == '!' && c1 == '=')
                        || (c == '&' && (c1 == '&' || c1 == '='))
                        || (c == '|' && (c1 == '|' || c1 == '='))
                        || (c == '+' && (c1 == '=' || c1 == '+'))
                        || (c == '-' && (c1 == '=' || c1 == '>' || c1 == '-'))
                        || (c == '*' && c1 == '=')
                        || (c == '/' && c1 == '=')
                        || (c == '%' && c1 == '=')
                        || (c == '^' && c1 == '=')
                        || (c == ':' && c1 == ':')) {
                    out.add(new Tok(TKind.OTHER, source.substring(i, i + 2)));
                    i += 2;
                    continue;
                }
                // `...` (variadic args marker) — must be a single
                // token so reconstruct doesn't insert spaces between
                // the dots, breaking declarations like
                // `int printf(const char *, ...);`.
                if (c == '.' && c1 == '.' && i + 2 < n
                        && source.charAt(i + 2) == '.') {
                    out.add(new Tok(TKind.OTHER, "..."));
                    i += 3;
                    continue;
                }
            }
            // OTHER: single char.
            out.add(new Tok(TKind.OTHER, String.valueOf(c)));
            i++;
        }
        return out;
    }

    /** Joins tokens back into a source string. Whitespace is
     *  inserted between adjacent non-punctuation tokens so the
     *  result is valid C. */
    private static String reconstruct(List<Tok> tokens) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < tokens.size(); i++) {
            Tok t = tokens.get(i);
            if (i > 0) {
                Tok prev = tokens.get(i - 1);
                // NEWLINE: never insert a space before it. The
                // newline itself already separates adjacent tokens
                // on the next line.
                if (t.kind == TKind.NEWLINE) {
                    // No space.
                } else if (prev.kind == TKind.NEWLINE) {
                    // NEWLINE: no space after it (the line break
                    // is the separator).
                } else if (!needsSpaceBetween(prev, t)) {
                    // No space.
                } else {
                    sb.append(' ');
                }
            }
            sb.append(t.text);
        }
        return sb.toString();
    }

    private static boolean needsSpaceBetween(Tok a, Tok b) {
        if (a.kind == TKind.LPAREN || a.kind == TKind.RPAREN
                || a.kind == TKind.COMMA) return false;
        if (b.kind == TKind.LPAREN || b.kind == TKind.RPAREN
                || b.kind == TKind.COMMA) return false;
        // Preprocessor directive introducer: '#' must be IMMEDIATELY
        // followed by the directive name (e.g. `#ifndef`, `#define`,
        // `#include`) per the C/C++ standard — adding a space between
        // `#` and the directive name makes CDT treat it as a stray
        // `#` operator instead of a preprocessor directive. R86
        // fix: never insert a space after `#`.
        if ("#".equals(a.text)) return false;
        if (a.kind == TKind.OTHER && a.text.matches("[A-Za-z_0-9]")) return true;
        if (b.kind == TKind.OTHER && b.text.matches("[A-Za-z_0-9]")) return true;
        return true;
    }
}
