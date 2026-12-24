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

import java.util.Collections;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.Map;
import java.util.Optional;

import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTNode;

/**
 * Side-channel that attaches {@link SourceLocation}s to TAC IR nodes.
 *
 * <p>The map lives at the {@link TacProgram} level and is populated by the
 * translators via {@link #recordInstruction}, {@link #recordVariable},
 * etc. Consumers (printer, IDE integration, SAST findings) look up the
 * location of a node by passing the node back to {@link #locationOf}.</p>
 *
 * <p>Because the IR is built from immutable records, attaching a location
 * afterwards without a side-channel would require either (a) adding a
 * {@code location} component to every record (very intrusive) or (b)
 * making the records mutable (breaks immutability). The side-channel
 * approach uses {@link IdentityHashMap} so that two structurally equal
 * instructions — emitted at different source locations — are treated
 * as distinct entries.</p>
 */
public final class SourceMap implements java.io.Serializable {

    /**
     * Pinned to the value Java derives for the current class shape,
     * so existing caches keep loading and later field additions do
     * not invalidate them.
     */
    private static final long serialVersionUID = -8252000927774422788L;

    private final Map<TacInstruction, SourceLocation> instLocs = new IdentityHashMap<>();
    private final Map<TacOperand.TacVar,  SourceLocation> varLocs = new IdentityHashMap<>();
    private final Map<String,             SourceLocation> funcLocs  = new HashMap<>(); // keyed by name
    private final Map<String,             SourceLocation> globalLocs = new HashMap<>(); // keyed by name

    /** Empty map. */
    public SourceMap() {}

    // ─────────────────────────── instruction locations ────────────────────

    public SourceMap recordInstruction(TacInstruction ins, SourceLocation loc) {
        if (ins != null && loc != null) instLocs.put(ins, loc);
        return this;
    }

    public Optional<SourceLocation> instructionLocation(TacInstruction ins) {
        return ins == null ? Optional.empty() : Optional.ofNullable(instLocs.get(ins));
    }

    /** Convenience: location string for {@code ins} (e.g. {@code "foo.c:12:5"}). */
    public String instructionShortForm(TacInstruction ins) {
        return instructionLocation(ins).map(SourceLocation::shortForm).orElse("<unknown>");
    }

    // ─────────────────────────── variable locations ──────────────────────

    public SourceMap recordVariable(TacOperand.TacVar v, SourceLocation loc) {
        if (v != null && loc != null) varLocs.put(v, loc);
        return this;
    }

    public Optional<SourceLocation> variableLocation(TacOperand.TacVar v) {
        return v == null ? Optional.empty() : Optional.ofNullable(varLocs.get(v));
    }

    // ─────────────────────────── function locations ──────────────────────

    public SourceMap recordFunction(String name, SourceLocation loc) {
        if (name != null && loc != null) funcLocs.put(name, loc);
        return this;
    }

    public Optional<SourceLocation> functionLocation(String name) {
        return name == null ? Optional.empty() : Optional.ofNullable(funcLocs.get(name));
    }

    // ─────────────────────────── global locations ────────────────────────

    public SourceMap recordGlobal(String name, SourceLocation loc) {
        if (name != null && loc != null) globalLocs.put(name, loc);
        return this;
    }

    public Optional<SourceLocation> globalLocation(String name) {
        return name == null ? Optional.empty() : Optional.ofNullable(globalLocs.get(name));
    }

    // ─────────────────────────── introspection / merge ──────────────────

    /** Number of recorded locations across all maps. */
    public int size() {
        return instLocs.size() + varLocs.size() + funcLocs.size() + globalLocs.size();
    }

    /** Unmodifiable view of all recorded instruction locations. */
    public Map<TacInstruction, SourceLocation> instructions() {
        return Collections.unmodifiableMap(instLocs);
    }

    /** Unmodifiable view of all recorded variable locations. */
    public Map<TacOperand.TacVar, SourceLocation> variables() {
        return Collections.unmodifiableMap(varLocs);
    }

    /** Unmodifiable view of all recorded function locations. */
    public Map<String, SourceLocation> functions() {
        return Collections.unmodifiableMap(funcLocs);
    }

    /** Unmodifiable view of all recorded global locations. */
    public Map<String, SourceLocation> globals() {
        return Collections.unmodifiableMap(globalLocs);
    }

    /** Merge {@code other} into {@code this}. Later writes win. */
    public SourceMap merge(SourceMap other) {
        if (other != null) {
            instLocs.putAll(other.instLocs);
            varLocs.putAll(other.varLocs);
            funcLocs.putAll(other.funcLocs);
            globalLocs.putAll(other.globalLocs);
        }
        return this;
    }

    // ─────────────────────────── CDT helpers ────────────────────────────

    /**
     * Build a {@link SourceLocation} from a CDT {@link IASTNode}. Returns
     * {@code null} if the node has no file location (synthetic nodes,
     * implicit constructors, etc.).
     */
    public static SourceLocation fromAst(IASTNode node) {
        if (node == null) return null;
        IASTFileLocation loc = node.getFileLocation();
        if (loc == null) return null;
        int sl = loc.getStartingLineNumber();
        int el = loc.getEndingLineNumber();
        if (sl < 1) sl = 1;
        if (el < sl) el = sl;
        // CDT's IASTFileLocation only exposes start/end line numbers and
        // a byte offset — not start/end columns. We default to column 1
        // with end-column 2 (single-cell range) so consumers always see
        // a valid range. Callers with more accurate column information
        // may overwrite via the Builder.
        int sc = 1;
        int ec = 2;
        String file = loc.getFileName();
        if (file == null) file = "<unknown>";
        return new SourceLocation(file, sl, sc, el, ec, null);
    }

    /** Variant of {@link #fromAst} that also records a snippet for the node. */
    public static SourceLocation fromAst(IASTNode node, String snippet) {
        SourceLocation base = fromAst(node);
        if (base == null) return null;
        return new SourceLocation(base.file(), base.startLine(), base.startColumn(),
                base.endLine(), base.endColumn(), snippet);
    }

    /** Merge {@code other} into a fresh map. */
    public static SourceMap merged(SourceMap a, SourceMap b) {
        SourceMap m = new SourceMap();
        if (a != null) m.merge(a);
        if (b != null) m.merge(b);
        return m;
    }
}