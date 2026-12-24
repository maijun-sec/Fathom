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

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IBasicType;
import org.eclipse.cdt.core.dom.ast.ICompositeType;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNamedTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPointerOperator;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IQualifierType;
import org.eclipse.cdt.core.dom.ast.IType;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "inconsistent-return-type".
 *
 * <p>Detects: a return statement whose value does not match the return type
 * the function declares - a value of a different kind, or no value at all in
 * a function that declares one.</p>
 *
 * <p>Covers MISRA C++:2023 rule 9.6.5 (Required).</p>
 *
 * <h2>Scope</h2>
 *
 * <p>The comparison is made between the kind of the declared return type and
 * the kind of the type of the returned expression: a basic type, a pointer,
 * a class or an enumeration. A type that the parser cannot resolve - a
 * type from an included header, for instance - is not compared, so the rule
 * stays silent rather than guessing.</p>
 */
public final class InconsistentReturnTypeChecker extends AbstractStyleCheck {

    /** The kinds of type the rule compares. */
    private enum Kind {
        VOID, BASIC, POINTER, REFERENCE, CLASS, ARRAY, FUNCTION, UNKNOWN
    }

    public InconsistentReturnTypeChecker() {
        super("inconsistent-return-type", "returned value does not match the return type",
                REQUIRED, IASTReturnStatement.class, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFunctionDefinition fn) {
            visitDefinition(fn, ctx);
            return;
        }
        if (node instanceof IASTReturnStatement ret) {
            visitReturn(ret, ctx);
        }
    }

    /** A return without a value in a function that declares one. */
    private void visitDefinition(IASTFunctionDefinition fn, StyleContext ctx) {
        Kind declared = declaredKind(fn);
        if (declared == Kind.VOID || declared == Kind.UNKNOWN) return;
        if (fn.getBody() == null) return;
        fn.getBody().accept(new ASTVisitor() {
            {
                shouldVisitStatements = true;
            }
            @Override
            public int visit(IASTStatement statement) {
                if (statement instanceof IASTReturnStatement ret
                        && ret.getReturnValue() == null) {
                    flag(ctx, ret, "return without a value in a function that declares '"
                            + typeName(fn) + "'");
                }
                return super.visit(statement);
            }
        });
    }

    /** A return whose value does not match the declared return type. */
    private void visitReturn(IASTReturnStatement ret, StyleContext ctx) {
        IASTExpression value = ret.getReturnValue();
        if (value == null) return;                     // the definition visit sees it
        IASTNode fn = StyleContext.enclosingFunction(ret);
        if (!(fn instanceof IASTFunctionDefinition fd)) return;
        Kind declared = declaredKind(fd);
        if (declared != Kind.BASIC && declared != Kind.POINTER
                && declared != Kind.CLASS) {
            return;
        }
        Kind actual = kindOf(value.getExpressionType());
        if (actual == Kind.UNKNOWN) return;
        if (!mismatches(declared, actual)) return;
        flag(ctx, ret, "returned value of type '" + actual
                + "' does not match the declared return type '" + declared + "'");
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Whether the returned kind cannot be the declared kind. */
    private static boolean mismatches(Kind declared, Kind actual) {
        if (actual == Kind.VOID) return true;
        switch (declared) {
            case BASIC:
                return actual == Kind.POINTER || actual == Kind.CLASS
                        || actual == Kind.ARRAY || actual == Kind.FUNCTION;
            case POINTER:
                return actual == Kind.BASIC || actual == Kind.CLASS;
            case CLASS:
                return actual == Kind.BASIC || actual == Kind.POINTER;
            default:
                return false;
        }
    }

    /** The kind of the return type a function declares. */
    private static Kind declaredKind(IASTFunctionDefinition fn) {
        if (fn.getDeclarator() != null) {
            for (IASTPointerOperator op : fn.getDeclarator().getPointerOperators()) {
                String raw = op.getRawSignature();
                if ("*".equals(raw)) return Kind.POINTER;
                if ("&".equals(raw)) return Kind.REFERENCE;
            }
        }
        if (fn.getDeclSpecifier() == null) return Kind.UNKNOWN;
        String raw = fn.getDeclSpecifier().getRawSignature();
        if (raw == null) return Kind.UNKNOWN;
        if ("void".equals(raw.trim())) return Kind.VOID;
        if (fn.getDeclSpecifier() instanceof IASTSimpleDeclSpecifier) {
            return Kind.BASIC;
        }
        if (fn.getDeclSpecifier() instanceof IASTNamedTypeSpecifier named) {
            IASTName name = named.getName();
            if (name != null) {
                Object binding = name.resolveBinding();
                if (binding instanceof ICompositeType) return Kind.CLASS;
            }
        }
        return Kind.UNKNOWN;
    }

    /** The kind of a resolved type. */
    private static Kind kindOf(IType type) {
        if (type == null) return Kind.UNKNOWN;
        if (type instanceof IQualifierType qualified) return kindOf(qualified.getType());
        if (type instanceof org.eclipse.cdt.core.dom.ast.IPointerType) return Kind.POINTER;
        if (type instanceof org.eclipse.cdt.core.dom.ast.IArrayType) return Kind.ARRAY;
        if (type instanceof ICompositeType) return Kind.CLASS;
        if (type instanceof org.eclipse.cdt.core.dom.ast.IFunctionType) return Kind.FUNCTION;
        if (type instanceof IBasicType basic) {
            try {
                return basic.getType() == IBasicType.t_void ? Kind.VOID : Kind.BASIC;
            } catch (org.eclipse.cdt.core.dom.ast.DOMException ex) {
                return Kind.UNKNOWN;
            }
        }
        return Kind.UNKNOWN;
    }

    /** The written form of the declared return type. */
    private static String typeName(IASTFunctionDefinition fn) {
        if (fn.getDeclSpecifier() == null) return "";
        String raw = fn.getDeclSpecifier().getRawSignature();
        return raw == null ? "" : raw.trim();
    }
}
