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
package io.github.maijunsec.fathom.style.ast;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.tac.ir.SourceLocation;

/**
 * Per-file context for the AST rule pass.
 *
 * <p><b>Ported from</b> {@code plumb-style/src/main/java/org/plumb/style/StyleContext.java}.
 * The Plumb original carries the parsed source, the rule registry, the
 * accumulated findings, the forced-rule set and the type solver. Fathom's
 * version keeps the parts that have a C/C++ meaning - the parsed source and the
 * accumulated findings - and drops the Java-only ones (type solver,
 * static-member lookup).</p>
 *
 * <p>One context is created per translation unit and handed to every checker.
 * Findings accumulate here; the rule set drains them into the shared
 * {@link io.github.maijunsec.fathom.reporter.FindingReporter} at the end of the file.</p>
 */
public final class StyleContext {

    private final IASTTranslationUnit unit;
    private final String file;
    private final String source;
    private final List<Finding> findings = new ArrayList<>();
    private String currentRule = "";

    public StyleContext(IASTTranslationUnit unit, String file) {
        this(unit, file, null);
    }

    /**
     * Create a context that also carries the source text.
     *
     * <p>The source text is optional. A rule that needs it - a rule about
     * comments, about indentation, about the raw shape of the file - reads it
     * from {@link #source()}; a rule that does not never touches it. The text is
     * carried here rather than re-read from disk so that the in-memory case
     * (a snippet parsed from a string) behaves the same as the on-disk case.</p>
     */
    public StyleContext(IASTTranslationUnit unit, String file, String source) {
        this.unit = Objects.requireNonNull(unit, "unit");
        this.file = file == null ? "<unknown>" : file;
        this.source = source == null ? "" : source;
    }

    /** The translation unit being checked. */
    public IASTTranslationUnit unit() { return unit; }

    /** The file the translation unit came from. */
    public String file() { return file; }

    /**
     * The source text the translation unit was parsed from, or the empty
     * string when the caller did not supply it.
     */
    public String source() { return source; }

    /**
     * The source text split into lines, without the line terminators.
     *
     * <p>Line <em>n</em> of the file is at index <em>n - 1</em>, which is the
     * numbering a finding's location uses.</p>
     */
    public List<String> sourceLines() {
        if (source.isEmpty()) return List.of();
        return java.util.Arrays.asList(source.split("\r\n|\n|\r", -1));
    }

    /** The findings accumulated so far, in emission order. */
    public List<Finding> findings() {
        return Collections.unmodifiableList(findings);
    }

    /** The rule currently being evaluated (set by the dispatcher). */
    public String currentRule() { return currentRule; }

    public StyleContext setCurrentRule(String ruleId) {
        this.currentRule = ruleId == null ? "" : ruleId;
        return this;
    }

    /** Record a finding. */
    public void report(Finding finding) {
        if (finding == null) return;
        findings.add(finding);
    }

    /** The number of findings recorded so far. */
    public int findingCount() { return findings.size(); }

    // ─────────────────────────── helpers ───────────────────────────

    /**
     * Derive a {@link SourceLocation} from a node's file location.
     *
     * <p>Returns {@code null} when the node carries no usable range. CDT
     * throws {@link UnsupportedOperationException} from {@code getFileLocation()}
     * for some synthesized nodes, so the exception is caught here rather than
     * at every call site.</p>
     */
    public static SourceLocation locationOf(IASTNode node) {
        if (node == null) return null;
        IASTFileLocation loc;
        try {
            loc = node.getFileLocation();
        } catch (UnsupportedOperationException ex) {
            return null;
        }
        if (loc == null) return null;
        int start = loc.getStartingLineNumber();
        int end = loc.getEndingLineNumber();
        if (start < 1) return null;
        if (end < start) end = start;
        String name = loc.getFileName();
        if (name == null) name = "<unknown>";
        return new SourceLocation.Builder(name, start, 1).end(end, 2).build();
    }

    /**
     * A location on one line of the file a node belongs to.
     *
     * <p>Some rules report a construct the AST gives no node for: the place a
     * nested comment opens, the line a comment splice hides. Such a rule knows
     * the line and needs a location that points at it.</p>
     *
     * <p>The file name is the one the node carries, so a finding placed this
     * way names the same file as the findings placed on the node itself.</p>
     *
     * @param node the node whose file the line belongs to
     * @param line the line to point at, counting from one
     * @return the location, or {@code null} when the node carries none
     */
    public static SourceLocation lineOf(IASTNode node, int line) {
        if (node == null || line < 1) return null;
        SourceLocation base = locationOf(node);
        if (base == null) return null;
        return new SourceLocation.Builder(base.file(), line, 1).end(line, 2).build();
    }

    /**
     * The raw source text of a node, with whitespace collapsed.
     *
     * <p>Useful for lexical rules (suffixes, casing, literal shape) where the
     * printed form of the AST is the thing under test.</p>
     */
    public static String textOf(IASTNode node) {
        if (node == null) return "";
        String raw = node.getRawSignature();
        if (raw == null) return "";
        return raw.replaceAll("\\s+", " ").trim();
    }

    /**
     * The nearest enclosing function definition of {@code node}, or
     * {@code null} when the node is not inside a function.
     */
    public static IASTNode enclosingFunction(IASTNode node) {
        for (IASTNode cur = node; cur != null; cur = cur.getParent()) {
            if (cur instanceof org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition) {
                return cur;
            }
        }
        return null;
    }

    /**
     * The qualified name of the function a node sits in, or {@code ""}.
     */
    public static String enclosingFunctionName(IASTNode node) {
        IASTNode fn = enclosingFunction(node);
        if (fn == null) return "";
        String sig = fn.getRawSignature();
        if (sig == null) return "";
        int paren = sig.indexOf('(');
        String head = paren < 0 ? sig : sig.substring(0, paren);
        head = head.replaceAll("\\s+", " ").trim();
        int lastSpace = head.lastIndexOf(' ');
        return lastSpace < 0 ? head : head.substring(lastSpace + 1);
    }
}
