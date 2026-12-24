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
package io.github.maijunsec.fathom.dfa.context;

import java.util.Objects;

/**
 * R30: field-depth configuration for field-sensitive analysis.
 *
 * <p>Independent of {@link AnalysisConfig} (call-string depth k). The two
 * dimensions are tuned independently: 3-CFA + 3-limit field-sensitivity is
 * a common combination.
 *
 * <p>Recommended:
 * <ul>
 *   <li>k=0: pure Steensgaard (baseline), no field discrimination</li>
 *   <li>k=1: track 1 field level (most common; removes 70%+ struct FPs)</li>
 *   <li>k=3: track up to a.b.c (three levels), balance precision / perf</li>
 *   <li>k>3: precision gains diminish rapidly, memory explodes</li>
 * </ul>
 */
public final class FieldSensitivityConfig {

    private final int fieldDepthLimit;
    private final boolean fieldSensitiveNullCheck;
    private final boolean fieldSensitiveOverflow;

    private FieldSensitivityConfig(Builder b) {
        if (b.fieldDepthLimit < 0) {
            throw new IllegalArgumentException(
                    "fieldDepthLimit must be >= 0; got " + b.fieldDepthLimit);
        }
        if (b.fieldDepthLimit > AccessPath.MAX_DEPTH) {
            throw new IllegalArgumentException(
                    "fieldDepthLimit must be <= " + AccessPath.MAX_DEPTH
                            + "; got " + b.fieldDepthLimit);
        }
        this.fieldDepthLimit = b.fieldDepthLimit;
        this.fieldSensitiveNullCheck = b.fieldSensitiveNullCheck;
        this.fieldSensitiveOverflow = b.fieldSensitiveOverflow;
    }

    public int fieldDepthLimit() { return fieldDepthLimit; }
    public boolean fieldSensitiveNullCheck() { return fieldSensitiveNullCheck; }
    public boolean fieldSensitiveOverflow() { return fieldSensitiveOverflow; }

    public boolean isFieldSensitive() { return fieldDepthLimit > 0; }

    public static final FieldSensitivityConfig DEFAULT = builder().build();

    public static Builder builder() { return new Builder(); }

    @Override
    public String toString() {
        return "FieldSensitivityConfig{depth=" + fieldDepthLimit
                + ", null=" + fieldSensitiveNullCheck
                + ", overflow=" + fieldSensitiveOverflow + "}";
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof FieldSensitivityConfig that)) return false;
        return fieldDepthLimit == that.fieldDepthLimit
                && fieldSensitiveNullCheck == that.fieldSensitiveNullCheck
                && fieldSensitiveOverflow == that.fieldSensitiveOverflow;
    }

    @Override
    public int hashCode() {
        return Objects.hash(fieldDepthLimit, fieldSensitiveNullCheck, fieldSensitiveOverflow);
    }

    public static final class Builder {
        private int fieldDepthLimit = 0;
        private boolean fieldSensitiveNullCheck = true;
        private boolean fieldSensitiveOverflow = true;

        public Builder fieldDepthLimit(int k) { this.fieldDepthLimit = k; return this; }
        public Builder fieldSensitiveNullCheck(boolean b) {
            this.fieldSensitiveNullCheck = b;
            return this;
        }
        public Builder fieldSensitiveOverflow(boolean b) {
            this.fieldSensitiveOverflow = b;
            return this;
        }
        public FieldSensitivityConfig build() { return new FieldSensitivityConfig(this); }
    }
}
