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
package io.github.maijunsec.fathom.agent.tool.astgrep;

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import io.github.maijunsec.fathom.tac.TacDemo;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Walks a CDT {@link IASTTranslationUnit} and collects every node
 * that matches the supplied query. The query is a small declarative
 * shape — modeled after {@code ast-grep -k KIND -p PATTERN} —
 * composed of:
 *
 * <ul>
 *   <li>{@code kind} — coarse AST family: {@code function_definition},
 *       {@code call_expression}, {@code declaration}, {@code name},
 *       {@code any} (default).</li>
 *   <li>{@code textRegex} — regex matched against
 *       {@link IASTNode#getRawSignature()}.</li>
 *   <li>{@code limit} — maximum matches kept per file.</li>
 * </ul>
 *
 * @see AstGrepTool
 */
final class CdtAstQuery {

    /** Coarse AST family — what kind of nodes to surface. */
    public enum Kind {
        ANY(null),
        FUNCTION_DEFINITION("function_definition"),
        CALL_EXPRESSION("call_expression"),
        DECLARATION("declaration"),
        STATEMENT("statement"),
        EXPRESSION("expression"),
        NAME("name"),
        RETURN_STATEMENT("return_statement"),
        IF_STATEMENT("if_statement"),
        BINARY_EXPRESSION("binary_expression");

        public final String label;
        Kind(String label) { this.label = label; }

        static Kind fromLabel(String s) {
            if (s == null || s.isBlank()) return ANY;
            String norm = s.toLowerCase(Locale.ROOT).replace('-', '_');
            for (Kind k : values()) {
                if (k.name().equalsIgnoreCase(norm)
                        || (k.label != null && k.label.equalsIgnoreCase(norm))) {
                    return k;
                }
            }
            return ANY;
        }
    }

    private CdtAstQuery() {}

    /** Compile a regex or return {@code null}. */
    public static Pattern compile(String raw) {
        if (raw == null || raw.isBlank()) return null;
        return Pattern.compile(raw);
    }

    /**
     * Run the query against one translation unit and return every
     * matching node (up to {@code limit}).
     */
    public static List<AstGrepMatch> run(
            Path file,
            IASTTranslationUnit tu,
            Kind kind,
            Pattern textRegex,
            int limit) {

        Objects.requireNonNull(file, "file");
        Objects.requireNonNull(tu,   "tu");
        Objects.requireNonNull(kind, "kind");

        List<AstGrepMatch> out = new ArrayList<>();
        Collector collector = new Collector(file, kind, textRegex, limit, out);
        tu.accept(collector);
        return out;
    }

    /** Run the query directly on source code (parses on-demand). */
    public static List<AstGrepMatch> runOnSource(
            Path file,
            String source,
            Kind kind,
            Pattern textRegex,
            int limit) {

        Objects.requireNonNull(source, "source");
        IASTTranslationUnit tu = TacDemo.parse(source);
        return run(file, tu, kind, textRegex, limit);
    }

    /** Cheap gate: is {@code node}'s family compatible with {@code kind}? */
    static boolean candidateFamily(Kind kind, IASTNode node) {
        if (kind == Kind.ANY) return true;
        return switch (kind) {
            case FUNCTION_DEFINITION -> node instanceof IASTDeclaration
                    && node.getClass().getSimpleName().equals("CPPASTFunctionDefinition");
            case CALL_EXPRESSION     -> node instanceof IASTExpression
                    && node.getClass().getSimpleName().equals("CPPASTFunctionCallExpression");
            case DECLARATION         -> node instanceof IASTDeclaration;
            case STATEMENT           -> node instanceof IASTStatement;
            case EXPRESSION          -> node instanceof IASTExpression;
            case NAME                -> node instanceof IASTIdExpression;
            case RETURN_STATEMENT    -> node.getClass().getSimpleName().equals("CPPASTReturnStatement");
            case IF_STATEMENT        -> node.getClass().getSimpleName().equals("CPPASTIfStatement");
            case BINARY_EXPRESSION   -> node.getClass().getSimpleName().equals("CPPASTBinaryExpression");
            case ANY                 -> true;
        };
    }

    /** AST visitor that runs the predicate at every node. */
    private static final class Collector extends ASTVisitor {
        private final Path file;
        private final Kind kind;
        private final Pattern textRegex;
        private final int limit;
        private final List<AstGrepMatch> out;

        Collector(Path file, Kind kind, Pattern textRegex,
                  int limit, List<AstGrepMatch> out) {
            this.file      = Objects.requireNonNull(file);
            this.kind      = Objects.requireNonNull(kind);
            this.textRegex = textRegex;
            this.limit     = limit;
            this.out       = Objects.requireNonNull(out);

            // The ASTVisitor API gates each visitor branch with one
            // of these booleans — they default to {@code false}.
            // Without turning them on, accept(this) never delivers
            // any nodes to our visit() overrides.
            this.shouldVisitTranslationUnit      = true;
            this.shouldVisitDeclarations         = true;
            this.shouldVisitStatements           = true;
            this.shouldVisitExpressions          = true;
            this.shouldVisitInitializers         = true;
            this.shouldVisitParameterDeclarations = true;
            this.shouldVisitDeclarators          = true;
            this.shouldVisitDeclSpecifiers       = true;
            this.shouldVisitNames                = true;
            this.shouldVisitArrayModifiers       = true;
            this.shouldVisitPointerOperators     = true;
            this.shouldVisitTypeIds              = true;
            this.shouldVisitDesignators          = true;
            this.shouldVisitBaseSpecifiers       = true;
            this.shouldVisitTemplateParameters   = true;
            this.shouldVisitCaptures             = true;
            this.shouldVisitVirtSpecifiers       = true;
            this.includeInactiveNodes            = true;
        }

        @Override
        public int visit(IASTTranslationUnit tu) {
            if (out.size() >= limit) return PROCESS_ABORT;
            // Visit the TU itself so an ANY-kind search matches the
            // whole translation unit as well.
            if (candidateFamily(kind, tu) && matches(tu, tu.getRawSignature())) {
                out.add(AstGrepMatch.fromNode(file, tu,
                        tu.getClass().getSimpleName()));
                if (out.size() >= limit) return PROCESS_ABORT;
            }
            // Recurse into every top-level child.
            for (IASTNode child : tu.getChildren()) {
                if (out.size() >= limit) return PROCESS_ABORT;
                if (child.accept(this) == false) continue;
            }
            return PROCESS_CONTINUE;
        }

        @Override
        public int visit(IASTDeclaration declaration) {
            return descend(declaration);
        }

        @Override
        public int visit(IASTStatement statement) {
            return descend(statement);
        }

        @Override
        public int visit(IASTExpression expression) {
            return descend(expression);
        }

        private int descend(IASTNode node) {
            if (out.size() >= limit) return PROCESS_ABORT;
            int rc = PROCESS_CONTINUE;
            if (candidateFamily(kind, node)) {
                String text = safeRaw(node);
                if (matches(node, text)) {
                    out.add(AstGrepMatch.fromNode(file, node,
                            node.getClass().getSimpleName()));
                    if (out.size() >= limit) return PROCESS_ABORT;
                }
            }
            for (IASTNode child : node.getChildren()) {
                if (out.size() >= limit) { rc = PROCESS_ABORT; break; }
                if (!child.accept(this)) continue;
            }
            return rc;
        }

        private static String safeRaw(IASTNode node) {
            try { return node.getRawSignature(); }
            catch (RuntimeException re) { return ""; }
        }

        private boolean matches(IASTNode node, String text) {
            // Without a regex or a specific kind, "any" still
            // matches (we already passed candidateFamily() which
            // returns true for ANY). With a regex, accept on first
            // hit OR null/empty text (defensive — call sites that
            // pass AST nodes without raw text should still match).
            if (textRegex == null) {
                return true;
            }
            if (text == null || text.isEmpty()) return false;
            return textRegex.matcher(text).find();
        }
    }
}
