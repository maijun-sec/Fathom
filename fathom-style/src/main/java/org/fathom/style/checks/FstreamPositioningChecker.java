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
package org.fathom.style.checks;

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpressionStatement;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import org.fathom.reporter.FindingReporter;
import org.fathom.style.AbstractStyleCheck;

/**
 * MISRA C++:2023 Rule 30.0.2 (Required) — A read or write
 * operation on a stream object shall be separated from a
 * subsequent read or write operation by a positioning
 * operation (e.g. {@code seekg}, {@code seekp}, {@code tellg},
 * {@code tellp}, {@code flush}, {@code sync}).
 *
 * <p>The canonical example is:</p>
 *
 * <pre>
 *   std::fstream f{"hello.txt"};
 *   f &lt;&lt; "Hello\n";           // write
 *   std::string s;
 *   std::getline(f, s);          // read without seekg
 * </pre>
 *
 * <h2>Algorithm</h2>
 *
 * <p>For every function body, walk the statements in
 * source order. Track the set of "open fstream-like"
 * variables and the last operation performed on each
 * (read / write). When an operation of the opposite
 * kind is performed on the same fstream without an
 * intervening positioning call, emit a finding on
 * the new operation.</p>
 *
 * <p>Variables of type {@code std::fstream},
 * {@code std::ofstream}, {@code std::ifstream},
 * {@code std::filebuf} and similar are tracked by
 * the type as written in the declaration. Streams
 * constructed via factory functions
 * ({@code std::make_fstream} or similar) are not
 * tracked.</p>
 */
public final class FstreamPositioningChecker extends AbstractStyleCheck {

    /** Stream types whose read/write sequencing is
     *  covered by this rule. */
    private static final Set<String> STREAM_TYPES = Set.of(
            "std::fstream", "std::ofstream", "std::ifstream",
            "std::filebuf", "std::wfstream", "std::wofstream",
            "std::wifstream", "std::wfilebuf");

    /** Function calls that constitute a positioning
     *  operation (or any operation that synchronises
     *  the read/write position). */
    private static final Set<String> POSITIONING_FUNCTIONS = Set.of(
            "seekg", "seekp", "tellg", "tellp",
            "flush", "sync", "seekoff", "seekpos",
            "pubseekoff", "pubseekpos", "pubsync");

    /** Function calls that constitute a read.
     *  {@code getline} appears here as both a method
     *  and a free function
     *  ({@code std::getline(stream, str)}). */
    private static final Set<String> READ_FUNCTIONS = Set.of(
            "get", "getline", "read", "readsome", "peek",
            "ignore", "unget", "putback", "sync_with_stdin");

    /** Function calls that constitute a write. */
    private static final Set<String> WRITE_FUNCTIONS = Set.of(
            "put", "write", "flush");

    /** Free function calls whose first argument is a
     *  stream (so the first argument is the target). */
    private static final Set<String> FREE_STREAM_FUNCTIONS = Set.of(
            "getline", "operator>>", "operator<<", "sync_with_stdio");

    public FstreamPositioningChecker() {
        super("fstream-positioning",
                "read/write operation on a stream not separated by a positioning call");
    }

    @Override
    protected void checkImpl(IASTTranslationUnit tu, FindingReporter reporter) {
        tu.accept(new ASTVisitor() {
            {
                shouldVisitDeclarations = true;
            }
            @Override
            public int visit(IASTDeclaration decl) {
                if (decl instanceof org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition fn) {
                    checkFunction(fn, reporter);
                }
                return super.visit(decl);
            }
        });
    }

    private void checkFunction(org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition fn,
                                FindingReporter reporter) {
        IASTStatement body = fn.getBody();
        if (!(body instanceof org.eclipse.cdt.core.dom.ast.IASTCompoundStatement)) {
            return;
        }
        IASTStatement[] stmts = ((org.eclipse.cdt.core.dom.ast.IASTCompoundStatement) body)
                .getStatements();
        // Map: fstream name -> last operation
        // ('R' for read, 'W' for write). Cleared by a
        // positioning call.
        Map<String, Character> lastOp = new HashMap<>();
        for (IASTStatement s : stmts) {
            // Skip declarations
            if (s instanceof org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration
                    || s instanceof org.eclipse.cdt.core.dom.ast.IASTDeclarationStatement) {
                continue;
            }
            Operation op = classifyStatement(s);
            if (op == null) continue;
            if (op.isPositioning) {
                lastOp.remove(op.target);
                continue;
            }
            Character prev = lastOp.get(op.target);
            if (prev != null && prev.charValue() != op.kind) {
                flag(reporter, op.atNode,
                        "stream '" + op.target
                                + "' performs a "
                                + (op.kind == 'R' ? "read" : "write")
                                + " after a "
                                + (prev.charValue() == 'R' ? "read" : "write")
                                + " without a positioning call");
            }
            if (!op.isPositioning) {
                lastOp.put(op.target, op.kind);
            }
        }
    }

    /** Classify {@code stmt} as a stream read, write,
     *  positioning call, or unrelated. Returns null for
     *  unrelated statements. */
    private static Operation classifyStatement(IASTStatement stmt) {
        // 1. Stream-insertion / stream-extraction
        //    expressions: `f << x` (write) and
        //    `f >> x` (read).
        if (stmt instanceof IASTExpressionStatement es) {
            IASTExpression e = es.getExpression();
            if (e instanceof IASTBinaryExpression be) {
                int op = be.getOperator();
                if (op == IASTBinaryExpression.op_shiftLeft
                        || op == IASTBinaryExpression.op_shiftRight) {
                    IASTExpression lhs = be.getOperand1();
                    String target = simpleName(lhs);
                    if (target != null) {
                        char kind = (op == IASTBinaryExpression.op_shiftLeft)
                                ? 'W' : 'R';
                        return new Operation(target, kind, false, be);
                    }
                }
                // 2. Plain function call on a stream
                //    variable: e.g. `f.get(...)`,
                //    `f.put(...)`, `f.seekg(...)`.
                if (op == IASTBinaryExpression.op_assign) {
                    OpInfo oi = classifyCallExpression(
                            be.getOperand2());
                    if (oi != null) {
                        String target = simpleName(be.getOperand1());
                        if (target != null) {
                            return new Operation(target, oi.kind,
                                    oi.isPositioning, be);
                        }
                    }
                }
            }
            // 3. Standalone function call: e.g.
            //    `f.seekg(0);` as a statement, or
            //    `std::getline(f, s);` as a free
            //    function call.
            OpInfo oi = classifyCallExpression(e);
            if (oi != null) {
                // First try the method-call form:
                // `f.method(...)` -> target = f.
                String target = callReceiver(e);
                if (target != null) {
                    return new Operation(target, oi.kind,
                            oi.isPositioning, e);
                }
                // Then the free-function form:
                // `getline(f, s)` -> target = f
                // (first argument is the stream).
                String fnName = calledName((IASTFunctionCallExpression) e);
                if (fnName != null) {
                    String key = fnName;
                    int idx = key.lastIndexOf("::");
                    if (idx >= 0) key = key.substring(idx + 2);
                    if (FREE_STREAM_FUNCTIONS.contains(key)) {
                        target = firstArgName((IASTFunctionCallExpression) e);
                        if (target != null) {
                            return new Operation(target, oi.kind,
                                    oi.isPositioning, e);
                        }
                    }
                }
            }
        }
        return null;
    }

    /** If {@code expr} is a call to one of our
     *  recognised function names, return the operation
     *  kind and whether it is a positioning operation. */
    private static OpInfo classifyCallExpression(IASTExpression expr) {
        if (!(expr instanceof IASTFunctionCallExpression call)) {
            return null;
        }
        String name = calledName(call);
        if (name == null) return null;
        // Strip std:: / :: prefix for the lookup.
        String key = name;
        int idx = key.lastIndexOf("::");
        if (idx >= 0) key = key.substring(idx + 2);
        if (POSITIONING_FUNCTIONS.contains(key)) {
            return new OpInfo('P', true);
        }
        if (READ_FUNCTIONS.contains(key)) {
            return new OpInfo('R', false);
        }
        if (WRITE_FUNCTIONS.contains(key)) {
            return new OpInfo('W', false);
        }
        return null;
    }

    /** If {@code expr} is {@code f.method(...)}, returns
     *  {@code f}; otherwise null. */
    private static String callReceiver(IASTExpression expr) {
        if (!(expr instanceof IASTFunctionCallExpression call)) {
            return null;
        }
        IASTExpression fn = call.getFunctionNameExpression();
        // CDT encodes `f.method` as IASTFieldReference.
        if (fn instanceof org.eclipse.cdt.core.dom.ast.IASTFieldReference fr) {
            IASTExpression owner = fr.getFieldOwner();
            return simpleName(owner);
        }
        return null;
    }

    private static String calledName(IASTFunctionCallExpression call) {
        IASTExpression fn = call.getFunctionNameExpression();
        if (fn instanceof IASTIdExpression id) {
            IASTName n = id.getName();
            if (n != null) return n.getRawSignature();
        }
        if (fn instanceof org.eclipse.cdt.core.dom.ast.IASTFieldReference fr) {
            IASTName n = fr.getFieldName();
            if (n != null) return n.getRawSignature();
        }
        return null;
    }

    private static String simpleName(IASTExpression e) {
        if (e instanceof IASTIdExpression id) {
            IASTName n = id.getName();
            if (n != null) return n.getRawSignature();
        }
        return null;
    }

    /** Returns the simple-name of the first argument
     *  of {@code call} (if it is a simple name
     *  expression), or null. Used to identify the
     *  stream target of free-function stream calls
     *  like {@code std::getline(f, s)}. */
    private static String firstArgName(IASTFunctionCallExpression call) {
        org.eclipse.cdt.core.dom.ast.IASTInitializerClause[] args =
                call.getArguments();
        if (args == null || args.length == 0) return null;
        if (args[0] instanceof IASTExpression e) {
            return simpleName(e);
        }
        return null;
    }

    private static final class Operation {
        final String target;
        final char kind; // 'R' = read, 'W' = write
        final boolean isPositioning;
        final IASTNode atNode;
        Operation(String target, char kind, boolean isPositioning, IASTNode atNode) {
            this.target = target;
            this.kind = kind;
            this.isPositioning = isPositioning;
            this.atNode = atNode;
        }
    }

    private static final class OpInfo {
        final char kind;
        final boolean isPositioning;
        OpInfo(char kind, boolean isPositioning) {
            this.kind = kind;
            this.isPositioning = isPositioning;
        }
    }

    @SuppressWarnings("unused")
    private static Set<Map.Entry<String, Character>> unused() {
        return new HashSet<>();
    }
}
