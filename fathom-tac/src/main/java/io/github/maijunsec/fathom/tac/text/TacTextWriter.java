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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * Writes a {@link TacProgram} to the stable, human-readable {@code .tac}
 * text format. The format is line-based and round-trippable via
 * {@link TacTextCodec}.
 *
 * <p>For v1 we emit a straightforward textual representation:
 * one line per instruction, blank line between blocks,
 * {@code function name(params) { ... }} blocks.</p>
 */
public final class TacTextWriter {

    /** Write {@code prog} to {@code out} in the {@code .tac} text format. */
    public void write(TacProgram prog, Path out) throws IOException {
        Files.writeString(out, format(prog), StandardCharsets.UTF_8);
    }

    /** Format {@code prog} as a {@code .tac} string. */
    public String format(TacProgram prog) {
        StringBuilder sb = new StringBuilder();
        for (TacProgram.GlobalVariable g : prog.globals()) {
            sb.append(g).append('\n');
        }
        for (TacFunction fn : prog.functions()) {
            formatFunction(sb, fn);
        }
        return sb.toString();
    }

    private void formatFunction(StringBuilder sb, TacFunction fn) {
        sb.append("function ").append(fn.name()).append('(');
        List<?> params = fn.parameters();
        for (int i = 0; i < params.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append(params.get(i));
        }
        sb.append(") {\n");
        for (TacBasicBlock block : fn.blocks()) {
            formatBlock(sb, block);
        }
        sb.append("}\n");
    }

    private void formatBlock(StringBuilder sb, TacBasicBlock block) {
        sb.append("  ").append(block.label()).append(":\n");
        for (TacInstruction ins : block.instructions()) {
            sb.append("    ").append(ins).append('\n');
        }
        sb.append('\n');
    }
}