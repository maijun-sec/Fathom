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

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "fstream-positioning".
 *
 * <p>Detects: a local stream that is written to and then read from, with no
 * positioning operation between the two.</p>
 *
 * <p>Covered by MISRA C++:2023 rule 30.0.2 (Required): a read that follows
 * a write without a positioning operation reads the position the write left
 * the stream at, not the position the program meant to read.</p>
 *
 * <p>The predicate is the order of the sites in the same function: a write,
 * then a read, and no {@code seekg} or {@code seekp} between them. A write
 * is an insertion ({@code <<}) or a {@code write()} call, a read is an
 * extraction ({@code >>}), a {@code read()} call or a {@code getline()} call,
 * and a positioning operation is a {@code seekg()} or {@code seekp()} call.
 * The rule works on the function's own subtree.</p>
 *
 * <p>The finding is reported on the read.</p>
 */
public final class FstreamPositioningChecker extends AbstractStyleCheck {

    /** One event on a stream: its offset, the stream and the node it happened at. */
    private record Event(int offset, String stream, IASTNode node) {}

    public FstreamPositioningChecker() {
        super("fstream-positioning", "stream read after a write without a positioning operation",
              REQUIRED, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition function)) return;

        Set<String> streams = new HashSet<>();
        for (LibraryRuleSupport.Local local : LibraryRuleSupport.localVariables(function)) {
            if (isStreamType(local.type())) streams.add(local.name());
        }
        if (streams.isEmpty()) return;

        List<Event> writes = new ArrayList<>();
        List<Event> reads = new ArrayList<>();
        List<Event> seeks = new ArrayList<>();

        for (IASTBinaryExpression binary
                : LibraryRuleSupport.collect(function, IASTBinaryExpression.class)) {
            int operator = binary.getOperator();
            if (operator != IASTBinaryExpression.op_shiftLeft
                    && operator != IASTBinaryExpression.op_shiftRight) {
                continue;
            }
            IASTExpression target = binary.getOperand1();
            if (!(target instanceof IASTIdExpression id)) continue;
            String stream = LibraryRuleSupport.rawName(id.getName());
            if (!streams.contains(stream)) continue;
            Event event = new Event(LibraryRuleSupport.offset(binary), stream, binary);
            if (operator == IASTBinaryExpression.op_shiftLeft) {
                writes.add(event);
            } else {
                reads.add(event);
            }
        }

        for (IASTFunctionCallExpression call
                : LibraryRuleSupport.collect(function, IASTFunctionCallExpression.class)) {
            String member = LibraryRuleSupport.memberName(call);
            String stream = memberOwnerName(call);
            if (stream != null && streams.contains(stream)) {
                Event event = new Event(LibraryRuleSupport.offset(call), stream, call);
                if ("write".equals(member)) {
                    writes.add(event);
                } else if ("read".equals(member)) {
                    reads.add(event);
                } else if ("seekg".equals(member) || "seekp".equals(member)) {
                    seeks.add(event);
                }
                continue;
            }
            // std::getline(stream, value) reads from the stream it is given.
            if (LibraryRuleSupport.callsStd(call, "getline")) {
                List<IASTExpression> arguments = LibraryRuleSupport.callArguments(call);
                if (arguments.isEmpty()) continue;
                String first = LibraryRuleSupport.idName(arguments.get(0));
                if (!first.isEmpty() && streams.contains(first)) {
                    reads.add(new Event(LibraryRuleSupport.offset(call), first, call));
                }
            }
        }

        writes.sort(Comparator.comparingInt(Event::offset));
        reads.sort(Comparator.comparingInt(Event::offset));
        seeks.sort(Comparator.comparingInt(Event::offset));

        for (Event read : reads) {
            int lastWrite = -1;
            for (Event write : writes) {
                if (write.offset() >= read.offset()) break;
                if (!write.stream().equals(read.stream())) continue;
                lastWrite = write.offset();
            }
            if (lastWrite < 0) continue;
            boolean repositioned = false;
            for (Event seek : seeks) {
                if (seek.offset() <= lastWrite) continue;
                if (seek.offset() >= read.offset()) break;
                if (!seek.stream().equals(read.stream())) continue;
                repositioned = true;
                break;
            }
            if (repositioned) continue;
            flag(ctx, read.node(), "the stream '" + read.stream() + "' is read "
                    + "after it was written to, with no positioning operation "
                    + "in between");
        }
    }

    /** The name of the object a member call is made on, {@code null} when it is not a member call. */
    private static String memberOwnerName(IASTFunctionCallExpression call) {
        IASTExpression owner = LibraryRuleSupport.memberOwner(call);
        if (owner == null) return null;
        String name = LibraryRuleSupport.idName(owner);
        return name.isEmpty() ? null : name;
    }

    /** True when a declared type name names one of the standard stream types. */
    private static boolean isStreamType(String declaredType) {
        if (declaredType == null) return false;
        String type = declaredType.trim();
        return type.equals("std::fstream") || type.equals("std::ifstream")
                || type.equals("std::ofstream") || type.equals("std::stringstream")
                || type.equals("std::istream") || type.equals("std::ostream")
                || type.equals("std::iostream");
    }
}
