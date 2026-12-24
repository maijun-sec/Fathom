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

import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "function-defined-in-header".
 *
 * <p>Detects: a function with external linkage that is defined in a header
 * file and is not marked {@code inline}.</p>
 *
 * <p>Covers MISRA C++:2023 rule 6.2.4 (Required): a header file shall not
 * contain a definition with external linkage unless it is inline.</p>
 *
 * <h2>Scope</h2>
 *
 * <p>Whether a file is a header is decided by its name: the extensions
 * {@code .h}, {@code .hh}, {@code .hpp}, {@code .hxx}, {@code .h++},
 * {@code .inl}, {@code .ipp} and {@code .tcc} belong to headers. A
 * definition in a source file is not reported.</p>
 */
public final class FunctionDefinedInHeaderChecker extends AbstractStyleCheck {

    /** The extensions that name a header file. */
    private static final String[] HEADER_EXTENSIONS = {
        ".h", ".hh", ".hpp", ".hxx", ".h++", ".inl", ".ipp", ".tcc"
    };

    public FunctionDefinedInHeaderChecker() {
        super("function-defined-in-header", "non-inline function is defined in a header",
                REQUIRED, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition fn)) return;
        if (!isHeaderFile(node)) return;
        if (isInline(fn)) return;
        if (hasInternalLinkage(fn)) return;
        String name = fn.getDeclarator() == null || fn.getDeclarator().getName() == null
                ? "" : fn.getDeclarator().getName().getRawSignature();
        flag(ctx, fn, "non-inline function '" + name + "' is defined in a header");
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Whether the file a node belongs to is a header. */
    private static boolean isHeaderFile(IASTNode node) {
        String file = fileNameOf(node);
        if (file == null) return false;
        String lower = file.toLowerCase(Locale.ROOT);
        for (String extension : HEADER_EXTENSIONS) {
            if (lower.endsWith(extension)) return true;
        }
        return false;
    }

    /** The name of the file a node belongs to. */
    private static String fileNameOf(IASTNode node) {
        try {
            IASTFileLocation location = node.getFileLocation();
            if (location == null) return null;
            return location.getFileName();
        } catch (UnsupportedOperationException ex) {
            return null;
        }
    }

    /** Whether a function definition is marked inline. */
    private static boolean isInline(IASTFunctionDefinition fn) {
        IASTDeclSpecifier specifier = fn.getDeclSpecifier();
        return specifier != null && specifier.isInline();
    }

    /** Whether a function definition has internal linkage. */
    private static boolean hasInternalLinkage(IASTFunctionDefinition fn) {
        IASTDeclSpecifier specifier = fn.getDeclSpecifier();
        return specifier != null
                && specifier.getStorageClass() == IASTDeclSpecifier.sc_static;
    }
}
