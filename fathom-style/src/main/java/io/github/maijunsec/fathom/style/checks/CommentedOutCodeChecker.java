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

import java.util.Locale;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTComment;
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;
import io.github.maijunsec.fathom.tac.ir.SourceLocation;

/**
 * Content-derived rule id: "commented-out-code".
 *
 * <p>Detects: a block of code that has been commented out - a comment
 * whose content is source code rather than prose.</p>
 *
 * <p>Covers MISRA C++:2023 directive 5.7.2: sections of code should not
 * be commented out. Code that is commented out is code that no compiler
 * sees and no tool checks, and it rots: the commented-out version and the
 * live version drift apart, and the reader has to work out which of the
 * two the author meant.</p>
 *
 * <p>Whether a comment holds code is decided by its text: the comment has
 * to <em>be</em> the code - it starts with a keyword, a type name, a call
 * or a block delimiter - and it has to carry a statement terminator, a
 * block delimiter or an assignment. A comment that only holds prose -
 * which is what a comment is for - does not, and neither does a comment
 * that shows a fragment of code while it talks about it.</p>
 *
 * <p>A comment that starts with a work marker - "TODO:", "FIXME:" and
 * the like - is judged on the text behind the marker.</p>
 *
 * <p>A run of line comments that all hold code is one block, and is
 * reported once.</p>
 */
public final class CommentedOutCodeChecker extends AbstractStyleCheck {

    /**
     * The keywords that make a comment look like code.
     *
     * <p>The keywords that are also everyday English words - "for", "if",
     * "class", "this" and the like - are left out: a prose sentence
     * uses them too, and the rule would then report ordinary
     * explanations. Code that uses them is caught by the other two
     * signals, because the keyword is followed by a bracket.</p>
     */
    private static final Set<String> KEYWORDS = Set.of(
            "auto", "bool", "char", "constexpr", "consteval", "constinit",
            "decltype", "double", "enum", "explicit", "extern", "float",
            "friend", "inline", "int", "mutable", "namespace", "noexcept",
            "nullptr", "operator", "private", "protected", "public",
            "register", "reinterpret_cast", "requires", "return", "signed",
            "sizeof", "static", "static_assert", "static_cast", "struct",
            "template", "typedef", "typeid", "typename", "union", "unsigned",
            "virtual", "void", "volatile", "wchar_t", "char8_t", "char16_t",
            "char32_t", "concept", "co_await", "co_return", "co_yield",
            "export", "thread_local", "const");

    /** The names that introduce a declaration of a variable. */
    private static final Set<String> TYPE_NAMES = Set.of(
            "int", "char", "void", "short", "long", "float", "double", "bool",
            "signed", "unsigned", "size_t", "wchar_t");

    /**
     * The markers that announce a piece of work in a comment.
     *
     * <p>A comment that starts with one of them says what it is about,
     * and the text behind the marker is the code the author left
     * behind. Without the allowance the rule would miss the commonest
     * shape of commented-out code.</p>
     */
    private static final Set<String> ACTION_MARKERS = Set.of(
            "todo", "fixme", "xxx", "hack", "note", "debug", "temp",
            "removed", "dead", "disabled");

    public CommentedOutCodeChecker() {
        super("commented-out-code", "block of code that has been commented out",
              ADVISORY, IASTNode.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTTranslationUnit unit)) return;
        IASTComment[] comments = unit.getComments();
        if (comments == null || comments.length == 0) return;
        int i = 0;
        while (i < comments.length) {
            IASTComment comment = comments[i];
            if (comment == null) {
                i++;
                continue;
            }
            if (comment.isBlockComment()) {
                if (looksLikeCode(textOf(comment))) {
                    report(ctx, startLine(comment), "commented-out code");
                }
                i++;
                continue;
            }
            // A run of line comments that all hold code is one block.
            if (!looksLikeCode(textOf(comment))) {
                i++;
                continue;
            }
            int firstLine = startLine(comment);
            int j = i + 1;
            while (j < comments.length && comments[j] != null
                    && !comments[j].isBlockComment()
                    && startLine(comments[j]) == startLine(comments[j - 1]) + 1
                    && looksLikeCode(textOf(comments[j]))) {
                j++;
            }
            report(ctx, firstLine, "commented-out code");
            i = j;
        }
    }

    /** Record a finding on a line the source carries. */
    private void report(StyleContext ctx, int line, String message) {
        if (line < 1) return;
        SourceLocation location = new SourceLocation.Builder(ctx.file(), line, 1)
                .end(line, 2).build();
        ctx.report(new Finding(kind(), severity(), message,
                /* function */ null,
                /* atInstruction */ null,
                location,
                /* counterexample */ null,
                ruleId()));
    }

    /** The text of a comment. */
    private static String textOf(IASTComment comment) {
        try {
            char[] text = comment.getComment();
            return text == null ? "" : new String(text);
        } catch (RuntimeException ex) {
            return "";
        }
    }

    /** The line the comment starts on. */
    private static int startLine(IASTComment comment) {
        try {
            IASTFileLocation location = comment.getFileLocation();
            return location == null ? 0 : location.getStartingLineNumber();
        } catch (UnsupportedOperationException ex) {
            return 0;
        }
    }

    /**
     * Whether the comment holds code rather than prose.
     *
     * <p>The comment has to carry a piece of code syntax and a piece of
     * code punctuation. The punctuation - a statement terminator, a
     * block delimiter or an assignment - alone is not enough, because
     * prose uses it too. The syntax is one of four things: a keyword of
     * the language, a name that is followed by a bracket (a call), a
     * type name that is followed by the name it declares, or a name
     * that is assigned to.</p>
     *
     * <p>A bracket on its own is not a piece of code punctuation: a
     * remark in brackets - "Category: Advisory (Directive)" - is prose,
     * and a rule that reported it would drown the real findings.</p>
     */
    private static boolean looksLikeCode(String raw) {
        String body = stripActionMarker(stripMarkers(raw));
        if (body.trim().isEmpty()) return false;
        if (!startsWithCode(body)) return false;
        boolean marker = false;
        boolean keyword = false;
        boolean call = false;
        boolean declaration = false;
        boolean assignment = false;
        int i = 0;
        int n = body.length();
        while (i < n) {
            char c = body.charAt(i);
            if (c == '"' || c == '\'') {
                i = endOfLiteral(body, i);
                continue;
            }
            if (c == ';' || c == '{' || c == '}') {
                marker = true;
                i++;
                continue;
            }
            if (c == '=' && !isComparison(body, i)) {
                marker = true;
                i++;
                continue;
            }
            if (Character.isLetter(c) || c == '_') {
                int start = i;
                while (i < n && (Character.isLetterOrDigit(body.charAt(i))
                        || body.charAt(i) == '_')) {
                    i++;
                }
                String word = body.substring(start, i);
                if (KEYWORDS.contains(word)) {
                    keyword = true;
                    continue;
                }
                int j = i;
                while (j < n && Character.isWhitespace(body.charAt(j))) j++;
                if (j < n && body.charAt(j) == '(') {
                    call = true;
                    continue;
                }
                if (j < n && body.charAt(j) == '=' && !isComparison(body, j)) {
                    assignment = true;
                    continue;
                }
                if (isTypeName(word)) {
                    int k = i;
                    while (k < n && (Character.isWhitespace(body.charAt(k))
                            || body.charAt(k) == '*')) {
                        k++;
                    }
                    if (k < n && (Character.isLetter(body.charAt(k))
                            || body.charAt(k) == '_')) {
                        declaration = true;
                    }
                }
                continue;
            }
            i++;
        }
        return marker && (keyword || call || declaration || assignment);
    }

    /** Whether the equals sign at the position is a comparison, not an assignment. */
    private static boolean isComparison(String body, int position) {
        char previous = position > 0 ? body.charAt(position - 1) : ' ';
        char next = position + 1 < body.length() ? body.charAt(position + 1) : ' ';
        return previous == '=' || previous == '!' || previous == '<' || previous == '>'
                || next == '=';
    }

    /**
     * Whether the comment starts with code rather than with prose.
     *
     * <p>A comment that shows a fragment of code - "elsewhere:
     * {@code extern int32_t counter;}" - documents the code, it does not
     * disable it. A comment that <em>is</em> the code - the whole
     * statement, the whole function - disables it. The comment therefore
     * has to start with a keyword, with a type name, with a call or with
     * a block delimiter.</p>
     */
    private static boolean startsWithCode(String body) {
        int i = 0;
        int n = body.length();
        while (i < n && Character.isWhitespace(body.charAt(i))) i++;
        if (i >= n) return false;
        char c = body.charAt(i);
        if (c == '{' || c == '}' || c == ';' || c == ')' || c == '*' || c == '&'
                || c == '(') {
            return true;
        }
        if (!Character.isLetter(c) && c != '_') return false;
        int start = i;
        while (i < n && (Character.isLetterOrDigit(body.charAt(i))
                || body.charAt(i) == '_')) {
            i++;
        }
        String word = body.substring(start, i);
        if (KEYWORDS.contains(word) || isTypeName(word)) return true;
        int j = i;
        while (j < n && Character.isWhitespace(body.charAt(j))) j++;
        return j < n && (body.charAt(j) == '(' || body.charAt(j) == '=');
    }

    /**
     * The comment without the marker that announces a piece of work.
     *
     * <p>"TODO: int dead() { ... }" is a commented-out statement; the
     * text behind the marker is the code.</p>
     */
    private static String stripActionMarker(String body) {
        int i = 0;
        int n = body.length();
        while (i < n && Character.isWhitespace(body.charAt(i))) i++;
        int start = i;
        while (i < n && (Character.isLetterOrDigit(body.charAt(i))
                || body.charAt(i) == '_')) {
            i++;
        }
        if (i == start) return body;
        String word = body.substring(start, i);
        if (!ACTION_MARKERS.contains(word.toLowerCase(Locale.ROOT))) {
            return body;
        }
        while (i < n && Character.isWhitespace(body.charAt(i))) i++;
        if (i >= n || body.charAt(i) != ':') return body;
        return body.substring(i + 1);
    }

    /**
     * Whether the name introduces a declared variable.
     *
     * <p>A built-in type is one, and so is a name that ends in
     * {@code _t}: that is the spelling the standard integer types use.</p>
     */
    private static boolean isTypeName(String word) {
        return TYPE_NAMES.contains(word) || word.endsWith("_t");
    }

    /**
     * The content of the comment without its markers.
     *
     * <p>The stars that decorate the lines of a block comment are
     * removed as well, so that the decoration is not mistaken for
     * code.</p>
     */
    private static String stripMarkers(String raw) {
        if (raw == null) return "";
        String text = raw.trim();
        if (text.startsWith("//")) return text.substring(2);
        if (text.startsWith("/*")) {
            int end = text.endsWith("*/") ? text.length() - 2 : text.length();
            text = text.substring(2, Math.max(2, end));
            StringBuilder sb = new StringBuilder();
            for (String line : text.split("\r\n|\n|\r", -1)) {
                String trimmed = line.trim();
                if (trimmed.startsWith("*")) trimmed = trimmed.substring(1).trim();
                sb.append(trimmed).append('\n');
            }
            return sb.toString();
        }
        return text;
    }

    /** The offset just after the literal that starts at {@code start}. */
    private static int endOfLiteral(String body, int start) {
        char quote = body.charAt(start);
        int i = start + 1;
        while (i < body.length()) {
            char c = body.charAt(i);
            if (c == '\\' && i + 1 < body.length()) {
                i += 2;
                continue;
            }
            if (c == quote) return i + 1;
            if (c == '\n') return i;
            i++;
        }
        return body.length();
    }
}
