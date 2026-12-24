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

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;

/**
 * Binary operators used by {@link TacInstruction.BinaryOp}.
 * 1-to-1 mapping onto {@code IASTBinaryExpression.Operator} plus a pretty-print
 * symbol. {@code COMMA} is the C/C++ sequencing operator.
 */
public enum BinaryOperator {

    PLUS       ("+"),
    MINUS      ("-"),
    MULT       ("*"),
    DIV        ("/"),
    MOD        ("%"),
    SHL        ("<<"),
    SHR        (">>"),
    BITAND     ("&"),
    BITOR      ("|"),
    BITXOR     ("^"),
    LOGICAL_AND("&&"),
    LOGICAL_OR ("||"),
    EQ         ("=="),
    NE         ("!="),
    LT         ("<"),
    LE         ("<="),
    GT         (">"),
    GE         (">="),
    ASSIGN     ("="),
    PLUS_ASSIGN  ("+="),
    MINUS_ASSIGN ("-="),
    MULT_ASSIGN  ("*="),
    DIV_ASSIGN   ("/="),
    MOD_ASSIGN   ("%="),
    SHL_ASSIGN   ("<<="),
    SHR_ASSIGN   (">>="),
    AND_ASSIGN   ("&="),
    OR_ASSIGN    ("|="),
    XOR_ASSIGN   ("^="),
    COMMA       (",");

    public final String symbol;

    BinaryOperator(String symbol) { this.symbol = symbol; }

    public boolean isLogical()   { return this == LOGICAL_AND || this == LOGICAL_OR; }
    public boolean isAssignment() {
        return this == ASSIGN || (this.ordinal() >= PLUS_ASSIGN.ordinal() && this.ordinal() <= XOR_ASSIGN.ordinal());
    }
    public boolean isCompoundAssignment() {
        return this.ordinal() >= PLUS_ASSIGN.ordinal() && this.ordinal() <= XOR_ASSIGN.ordinal();
    }

    /** ASSIGN -> null; x += y -> PLUS; etc. */
    public BinaryOperator compoundToPlain() {
        if (!isCompoundAssignment()) return this;
        switch (this) {
            case PLUS_ASSIGN:  return PLUS;
            case MINUS_ASSIGN: return MINUS;
            case MULT_ASSIGN:  return MULT;
            case DIV_ASSIGN:   return DIV;
            case MOD_ASSIGN:   return MOD;
            case SHL_ASSIGN:   return SHL;
            case SHR_ASSIGN:   return SHR;
            case AND_ASSIGN:   return BITAND;
            case OR_ASSIGN:    return BITOR;
            case XOR_ASSIGN:   return BITXOR;
            default: return this;
        }
    }

    /** Map a CDT IASTBinaryExpression.op_* constant to our enum. */
    public static BinaryOperator fromKind(int kind) {
        switch (kind) {
            case IASTBinaryExpression.op_plus:           return PLUS;
            case IASTBinaryExpression.op_minus:          return MINUS;
            case IASTBinaryExpression.op_multiply:       return MULT;
            case IASTBinaryExpression.op_divide:         return DIV;
            case IASTBinaryExpression.op_modulo:         return MOD;
            case IASTBinaryExpression.op_shiftLeft:      return SHL;
            case IASTBinaryExpression.op_shiftRight:     return SHR;
            case IASTBinaryExpression.op_binaryAnd:      return BITAND;
            case IASTBinaryExpression.op_binaryOr:       return BITOR;
            case IASTBinaryExpression.op_binaryXor:      return BITXOR;
            case IASTBinaryExpression.op_logicalAnd:     return LOGICAL_AND;
            case IASTBinaryExpression.op_logicalOr:      return LOGICAL_OR;
            case IASTBinaryExpression.op_equals:         return EQ;
            case IASTBinaryExpression.op_notequals:      return NE;
            case IASTBinaryExpression.op_lessThan:       return LT;
            case IASTBinaryExpression.op_lessEqual:      return LE;
            case IASTBinaryExpression.op_greaterThan:    return GT;
            case IASTBinaryExpression.op_greaterEqual:   return GE;
            case IASTBinaryExpression.op_assign:         return ASSIGN;
            case IASTBinaryExpression.op_plusAssign:     return PLUS_ASSIGN;
            case IASTBinaryExpression.op_minusAssign:    return MINUS_ASSIGN;
            case IASTBinaryExpression.op_multiplyAssign: return MULT_ASSIGN;
            case IASTBinaryExpression.op_divideAssign:   return DIV_ASSIGN;
            case IASTBinaryExpression.op_moduloAssign:   return MOD_ASSIGN;
            case IASTBinaryExpression.op_shiftLeftAssign:return SHL_ASSIGN;
            case IASTBinaryExpression.op_shiftRightAssign:return SHR_ASSIGN;
            case IASTBinaryExpression.op_binaryAndAssign: return AND_ASSIGN;
            case IASTBinaryExpression.op_binaryOrAssign:  return OR_ASSIGN;
            case IASTBinaryExpression.op_binaryXorAssign: return XOR_ASSIGN;
            case IASTBinaryExpression.op_pmdot:          return COMMA;
            case IASTBinaryExpression.op_pmarrow:        return COMMA;
            default: return null;
        }
    }
}