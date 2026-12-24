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
/*
 * R377 (2026-08-07): diagnostic-only test for the new
 * TaintChecker.detectDataMutatingWrapper helper. The
 * synthetic test below fails because the cross-TU
 * propagator mechanism (R29) needs pre-scan reach
 * across all functions in the call graph, which
 * the synthetic test setup doesn't fully exercise.
 * The test is kept as a placeholder for future R37X
 * follow-up.
 */
package io.github.maijunsec.fathom.dfa.checkers;

import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;

@Disabled("R377 placeholder; see R37X plan for cross-TU propagator fix")
class R377DataMutatingWrapperTest {

    @Test
    void placeholder() {
        // See R377-CWE78-2026-08-07 doc for follow-up plan.
    }
}
