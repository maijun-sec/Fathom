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
package io.github.maijunsec.fathom.cdtast;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IASTArrayModifier;
import org.eclipse.cdt.core.dom.ast.IASTAttribute;
import org.eclipse.cdt.core.dom.ast.IASTAttributeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTComment;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEnumerationSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTInitializer;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTPointerOperator;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorStatement;
import org.eclipse.cdt.core.dom.ast.IASTProblem;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.IASTTypeId;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCapture;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTClassVirtSpecifier;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTDecltypeSpecifier;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTDesignator;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNamespaceDefinition;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTTemplateParameter;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTVirtSpecifier;

/**
 * Walks a parsed translation unit and records every concrete AST node
 * class (along with the snippet that produced it).
 *
 * <p>Eclipse's {@link ASTVisitor} framework exposes a fixed set of
 * {@code visit(...)} methods &mdash; one per AST node family &mdash;
 * so the cataloging visitor overrides every one of them. Preprocessor
 * statements and comments are not part of the visitor framework and are
 * handled separately by {@link #walkExtras(IASTTranslationUnit)}.</p>
 */
public final class AstTreeDumper {

    private final List<AstSnippet> lineIndex;

    /** Family -> (concrete class simple name -> snippet labels). */
    private final Map<String, Map<String, Set<String>>> catalog = new LinkedHashMap<>();

    public AstTreeDumper() {
        this(null);
    }

    public AstTreeDumper(List<AstSnippet> lineIndex) {
        this.lineIndex = lineIndex;
    }

    public Map<String, Map<String, Set<String>>> catalog() {
        return catalog;
    }

    public ASTVisitor visitor() {
        return new RecordingVisitor();
    }

    /** Walk the TU with the recording visitor. */
    public void walk(IASTTranslationUnit tu) {
        tu.accept(visitor());
    }

    /**
     * Visit preprocessor statements and comments (which are not part of
     * the {@link ASTVisitor} framework). We piggy-back on
     * {@link #record(IASTNode)} so they show up in the catalog.
     */
    public void walkExtras(IASTTranslationUnit tu) {
        for (IASTPreprocessorStatement s : tu.getAllPreprocessorStatements()) {
            record(s);
        }
        for (IASTComment c : tu.getComments()) {
            record(c);
        }
    }

    /** Record the concrete class of {@code node} under the snippet it came from. */
    public void record(IASTNode node) {
        if (node == null) {
            return;
        }
        String family = "<root>";
        String snippet = "<global>";
        if (lineIndex != null && !lineIndex.isEmpty()) {
            int line = 0;
            try {
                IASTFileLocation loc = node.getFileLocation();
                line = loc == null ? 0 : loc.getStartingLineNumber();
            } catch (UnsupportedOperationException ignored) {
                line = 0;
            }
            if (line > 0) {
                int cursor = 0;
                for (AstSnippet s : lineIndex) {
                    int snippetLines = s.source().split("\n", -1).length;
                    int next = cursor + snippetLines;
                    if (line > cursor && line <= next) {
                        family = s.family();
                        snippet = s.label();
                        break;
                    }
                    cursor = next;
                }
            }
        }
        String cls = node.getClass().getSimpleName();
        Map<String, Set<String>> byFamily = catalog.computeIfAbsent(family, k -> new LinkedHashMap<>());
        byFamily.computeIfAbsent(cls, k -> new LinkedHashSet<>()).add(snippet);
    }

    /**
     * The {@code visit(...)} overrides below serve as entry points that
     * file every node. {@code ASTVisitor(true)} enables all
     * {@code shouldVisit*} flags, so calling {@code tu.accept(visitor)}
     * dispatches to every override below for every node in the AST.
     */
    private final class RecordingVisitor extends ASTVisitor {

        RecordingVisitor() {
            super(true);
            shouldVisitAmbiguousNodes = false;
            shouldVisitImplicitNames   = false;
            shouldVisitTokens         = false;
            includeInactiveNodes      = false;
        }

        @Override public int visit(IASTTranslationUnit tu) { record(tu); return super.visit(tu); }
        @Override public int visit(IASTName n)            { record(n);  return super.visit(n); }
        @Override public int visit(IASTDeclaration d)     { record(d);  return super.visit(d); }
        @Override public int visit(IASTDeclarator d)      { record(d);  return super.visit(d); }
        @Override public int visit(IASTDeclSpecifier d)   { record(d);  return super.visit(d); }
        @Override public int visit(IASTExpression e)      { record(e);  return super.visit(e); }
        @Override public int visit(IASTInitializer i)     { record(i);  return super.visit(i); }
        @Override public int visit(IASTParameterDeclaration p) { record(p); return super.visit(p); }
        @Override public int visit(IASTPointerOperator p) { record(p);  return super.visit(p); }
        @Override public int visit(IASTStatement s)       { record(s);  return super.visit(s); }
        @Override public int visit(IASTTypeId t)          { record(t);  return super.visit(t); }
        @Override public int visit(IASTArrayModifier m)   { record(m);  return super.visit(m); }
        @Override public int visit(IASTAttribute a)       { record(a);  return super.visit(a); }
        @Override public int visit(IASTAttributeSpecifier s) { record(s); return super.visit(s); }
        @Override public int visit(IASTProblem p)         { record(p);  return super.visit(p); }

        @Override public int visit(IASTEnumerationSpecifier.IASTEnumerator e) { record(e); return super.visit(e); }
        @Override public int visit(ICPPASTCompositeTypeSpecifier.ICPPASTBaseSpecifier b) { record(b); return super.visit(b); }
        @Override public int visit(ICPPASTNamespaceDefinition n)   { record(n); return super.visit(n); }
        @Override public int visit(ICPPASTTemplateParameter p)     { record(p); return super.visit(p); }
        @Override public int visit(ICPPASTCapture c)               { record(c); return super.visit(c); }
        @Override public int visit(ICPPASTDesignator d)            { record(d); return super.visit(d); }
        @Override public int visit(ICPPASTVirtSpecifier v)         { record(v); return super.visit(v); }
        @Override public int visit(ICPPASTClassVirtSpecifier v)    { record(v); return super.visit(v); }
        @Override public int visit(ICPPASTDecltypeSpecifier d)     { record(d); return super.visit(d); }
    }
}
