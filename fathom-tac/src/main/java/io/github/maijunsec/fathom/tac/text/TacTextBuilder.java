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
package io.github.maijunsec.fathom.tac.text;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * Convenience builder for assembling a {@link TacProgram} in tests.
 *
 * <p>Mirrors the API surface of {@code TacBuilder} but at a much smaller
 * granularity — just enough to construct golden IR for round-trip tests
 * without going through the AST translators.</p>
 */
public final class TacTextBuilder {

    private final TacProgram program = new TacProgram();

    public TacTextBuilder addFunction(String name, java.util.function.Consumer<FnBuilder> b) {
        FnBuilder fn = new FnBuilder(name);
        b.accept(fn);
        program.addFunction(fn.build());
        return this;
    }

    public TacProgram build() { return program; }

    /** Fluent builder for one {@link TacFunction}. */
    public static final class FnBuilder {
        private final String name;
        private final List<TacOperand.TacVar> params = new ArrayList<>();
        private TacFunction fn;

        public FnBuilder(String name) { this.name = name; }

        public FnBuilder param(String pname) {
            params.add(new TacOperand.TacVar(pname, 0, TacType.UNKNOWN));
            return this;
        }

        public FnBuilder block(String label, java.util.function.Consumer<BlockBuilder> b) {
            if (fn == null) {
                fn = new TacFunction(name, TacType.UNKNOWN, params);
            }
            TacBasicBlock prev = null;
            for (TacBasicBlock existing : fn.blocks()) prev = existing;
            TacBasicBlock block = new TacBasicBlock(label);
            BlockBuilder bb = new BlockBuilder(block);
            b.accept(bb);
            fn.addBlock(block);
            if (prev != null && !prev.isTerminated()) {
                fn.wire(prev.label(), block.label());
            }
            return this;
        }

        public TacFunction build() {
            if (fn == null) fn = new TacFunction(name, TacType.UNKNOWN, params);
            return fn;
        }
    }

    /** Fluent builder for one {@link TacBasicBlock}. */
    public static final class BlockBuilder {
        private final TacBasicBlock block;
        public BlockBuilder(TacBasicBlock b) { this.block = b; }
        public BlockBuilder emit(TacInstruction ins) {
            block.appendInstruction(ins);
            return this;
        }
        public BlockBuilder assign(String name, int version, TacOperand src) {
            block.appendInstruction(new TacInstruction.Assign(
                    new TacOperand.TacVar(name, version, TacType.UNKNOWN), src));
            return this;
        }
        public BlockBuilder ret() {
            block.appendInstruction(new TacInstruction.Return(null));
            return this;
        }
        public BlockBuilder ret(TacOperand v) {
            block.appendInstruction(new TacInstruction.Return(v));
            return this;
        }
        public BlockBuilder gotoL(String label) {
            block.appendInstruction(new TacInstruction.Goto(label));
            return this;
        }
        public BlockBuilder branch(TacOperand cond, String t, String f) {
            block.appendInstruction(new TacInstruction.Branch(cond, t, f));
            return this;
        }
    }
}