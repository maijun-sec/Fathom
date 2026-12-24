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
package io.github.maijunsec.fathom.dfa.checkers.util;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

/**
 * R176 follow-up (2026-08-03): unit tests for the shared
 * {@link ParamUtil}. Covers the 3 calling conventions used
 * across the 4 checkers (IntegerOverflow, Uninit, Cwe476,
 * ReturnStackAddr) and the SSA version stripping behaviour.
 */
class ParamUtilTest {

    /** Build a minimal TacFunction with the given parameter names. */
    private static TacFunction fnWithParams(String... paramNames) {
        List<TacOperand.TacVar> params = new ArrayList<>();
        for (String n : paramNames) {
            params.add(new TacOperand.TacVar(n, 0,
                    new TacType.Primitive(TacType.PrimitiveKind.INT, 4), 0));
        }
        return new TacFunction("testFn", null, params);
    }

    @Test
    void isParameterStripsSsaVersion() {
        TacFunction fn = fnWithParams("strm", "data", "n");
        // strm_0 (version 0 reference) should match the bare-name "strm" param.
        assertTrue(ParamUtil.isParameter(fn, v("strm", 0)),
                "strm_0 should match param 'strm' after version strip");
        assertTrue(ParamUtil.isParameter(fn, v("strm", 1)),
                "strm_1 should also match (bare-name match)");
        assertTrue(ParamUtil.isParameter(fn, v("data", 5)),
                "data_5 should match param 'data'");
        assertTrue(ParamUtil.isParameter(fn, v("n", 0)),
                "n_0 should match param 'n'");
    }

    @Test
    void isParameterReturnsFalseForLocals() {
        TacFunction fn = fnWithParams("x", "y");
        // 'i' is a local, not a param.
        assertFalse(ParamUtil.isParameter(fn, v("i", 0)),
                "local 'i' should not match any param");
        assertFalse(ParamUtil.isParameter(fn, v("tmp", 0)),
                "local 'tmp' should not match any param");
    }

    @Test
    void isParameterReturnsFalseForNullInputs() {
        TacFunction fn = fnWithParams("x");
        assertFalse(ParamUtil.isParameter(null, v("x", 0)),
                "null fn should return false");
        assertFalse(ParamUtil.isParameter(fn, null),
                "null v should return false");
    }

    @Test
    void isParameterByNameDoesNotStripSsa() {
        TacFunction fn = fnWithParams("foo", "bar");
        // With bare-name params, a v.name() == "foo" (no
        // version) still matches.
        assertTrue(ParamUtil.isParameterByName(fn, "foo"),
                "bare-name match should work");
        assertTrue(ParamUtil.isParameterByName(fn, "bar"),
                "bare-name match should work");
        assertFalse(ParamUtil.isParameterByName(fn, "baz"),
                "non-existent name should not match");
    }

    @Test
    void isParameterByFullNameRequiresExactMatch() {
        TacFunction fn = fnWithParams("foo_0", "bar_0");
        // Full-name match: foo_0 matches "foo_0" param.
        assertTrue(ParamUtil.isParameterByFullName(fn, v("foo_0", 0)),
                "exact full-name match should work");
        // foo_1 should NOT match foo_0 (different SSA version).
        assertFalse(ParamUtil.isParameterByFullName(fn, v("foo_1", 0)),
                "different SSA version should not match (full-name mode)");
        // foo (no version) should NOT match foo_0.
        assertFalse(ParamUtil.isParameterByFullName(fn, v("foo", 0)),
                "bare name should not match foo_0 (full-name mode)");
    }

    @Test
    void isBinaryOpOnParameterDetectsEitherSide() {
        TacFunction fn = fnWithParams("data", "n");
        // BinaryOp signature: (target, op, left, right)
        // left is param
        TacInstruction.BinaryOp leftParam = new TacInstruction.BinaryOp(
                v("t1", 0), BinaryOperator.PLUS,
                v("data", 0),
                new TacOperand.TacConst(1, new TacType.Primitive(
                        TacType.PrimitiveKind.INT, 4)));
        assertTrue(ParamUtil.isBinaryOpOnParameter(fn, leftParam),
                "BinaryOp with param on left should match");
        // right is param
        TacInstruction.BinaryOp rightParam = new TacInstruction.BinaryOp(
                v("t2", 0), BinaryOperator.PLUS,
                new TacOperand.TacConst(1, new TacType.Primitive(
                        TacType.PrimitiveKind.INT, 4)),
                v("n", 0));
        assertTrue(ParamUtil.isBinaryOpOnParameter(fn, rightParam),
                "BinaryOp with param on right should match");
    }

    @Test
    void isBinaryOpOnParameterReturnsFalseForBothLocals() {
        TacFunction fn = fnWithParams("data");
        // Both sides are locals (not params).
        TacInstruction.BinaryOp localOnly = new TacInstruction.BinaryOp(
                v("t3", 0), BinaryOperator.PLUS,
                v("i", 0), v("j", 0));
        assertFalse(ParamUtil.isBinaryOpOnParameter(fn, localOnly),
                "BinaryOp with both sides local should not match");
    }

    @Test
    void isAllDigitsHandlesEdgeCases() {
        assertTrue(ParamUtil.isAllDigits("0"));
        assertTrue(ParamUtil.isAllDigits("12345"));
        assertFalse(ParamUtil.isAllDigits(""), "empty string should return false");
        assertFalse(ParamUtil.isAllDigits(null), "null should return false");
        assertFalse(ParamUtil.isAllDigits("12a"), "non-digit char should return false");
        assertFalse(ParamUtil.isAllDigits("a12"), "leading non-digit should return false");
        assertFalse(ParamUtil.isAllDigits("-12"), "negative sign should return false");
        assertFalse(ParamUtil.isAllDigits("1.5"), "decimal should return false");
    }

    /** Helper: build a TacVar with the given name and version. */
    private static TacOperand.TacVar v(String name, int version) {
        return new TacOperand.TacVar(name, version,
                new TacType.Primitive(TacType.PrimitiveKind.INT, 4), 0);
    }
}
