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

import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

/**
 * Unary operators used by {@link TacInstruction.UnaryOp}.
 * Mirrors IASTUnaryExpression.op_*.
 */
public enum UnaryOperator {

    PLUS     ("+"),
    MINUS    ("-"),
    NOT      ("!"),
    BITNOT   ("~"),
    DEREF    ("*"),
    ADDR     ("&"),
    PRE_INC  ("++"),
    PRE_DEC  ("--"),
    POST_INC ("++"),
    POST_DEC("--"),
    SIZEOF   ("sizeof"),
    ALIGNOF  ("alignof"),
    TYPEOF   ("typeof"),
    TYPEID   ("typeid"),
    NOEXCEPT ("noexcept"),
    PACK_SIZE("...x"),
    LABEL_REF("&&label"),
    INTEGER_PACK("integer-pack"),
    BRACKETED("[ ]");

    public final String symbol;

    UnaryOperator(String symbol) { this.symbol = symbol; }

    public boolean isIncrement() { return this == PRE_INC || this == PRE_DEC || this == POST_INC || this == POST_DEC; }
    public boolean isPost()      { return this == POST_INC || this == POST_DEC; }

    public static UnaryOperator fromKind(int kind) {
        switch (kind) {
            case IASTUnaryExpression.op_plus:         return PLUS;
            case IASTUnaryExpression.op_minus:        return MINUS;
            case IASTUnaryExpression.op_not:          return NOT;
            case IASTUnaryExpression.op_tilde:        return BITNOT;
            case IASTUnaryExpression.op_star:         return DEREF;
            case IASTUnaryExpression.op_amper:        return ADDR;
            case IASTUnaryExpression.op_prefixIncr:   return PRE_INC;
            case IASTUnaryExpression.op_prefixDecr:   return PRE_DEC;
            case IASTUnaryExpression.op_postFixIncr:  return POST_INC;
            case IASTUnaryExpression.op_postFixDecr:  return POST_DEC;
            case IASTUnaryExpression.op_sizeof:       return SIZEOF;
            case IASTUnaryExpression.op_alignOf:      return ALIGNOF;
            case IASTUnaryExpression.op_typeof:       return TYPEOF;
            case IASTUnaryExpression.op_typeid:       return TYPEID;
            case IASTUnaryExpression.op_noexcept:     return NOEXCEPT;
            // v2.0: bracketed primary `(expr)`. Without this case
            // UnaryOperator.fromKind returns null for op 11, so
            // `translateUnary` lowered `(p != NULL)` to constant 0.
            // That erased the inner expression from the IR and made
            // the Juliet CWE476 binary_if family unreportable
            // (`(p != NULL) & (p->intOne == 5)` lowered to
            // `0 & 0` so the deref `p->intOne` vanished).
            case IASTUnaryExpression.op_bracketedPrimary: return BRACKETED;
            // R254: `sizeof...(args)` - the size of a parameter pack.
            // Without this case `fromKind` returned null for op 16, so
            // the expression was lowered to a zero the program never
            // had, and the whole variadic template was reported as a
            // loss.
            case IASTUnaryExpression.op_sizeofParameterPack: return PACK_SIZE;
            default: return null;
        }
    }
}