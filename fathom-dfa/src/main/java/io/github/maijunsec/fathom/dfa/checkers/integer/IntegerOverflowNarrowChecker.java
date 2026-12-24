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
package io.github.maijunsec.fathom.dfa.checkers.integer;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;

import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R166: CWE-190 (Integer overflow / wraparound) narrow-whitelist
 * checker.
 *
 * <p>Complements the existing detailed {@link IntegerOverflowChecker}
 * (179K bytes with Z3 path-condition analysis) by detecting the
 * narrow pattern that NVD 2024-2025 CWE-190 / CWE-191 CVEs
 * repeatedly show.</p>
 *
 * <h3>One pattern</h3>
 *
 * <ol>
 *   <li><b>Pattern A — signed arithmetic on attacker-controlled
 *       operand, no overflow guard</b>. A {@code BinaryOp(ADD/SUB/MUL)}
 *       on signed types where at least one operand is a non-const
 *       {@code TacVar} (likely attacker-controlled), and the result
 *       is consumed (assigned / used as array size / etc.). CVE
 *       references: CVE-2025-27918 (Windows integer overflow),
 *       CVE-2025-3277 (SQLite integer overflow),
 *       CVE-2025-21748 (Linux kernel integer overflow),
 *       CVE-2024-47606 (GStreamer integer underflow),
 *       CVE-2018-9388 (Android integer underflow),
 *       CVE-2024-0808 (Fedora WebUI integer underflow).</li>
 * </ol>
 *
 * <h3>False-positive suppression (R166 hard requirement, 5 rules)</h3>
 *
 * <p>Integer-overflow checks are notorious for over-firing on
 * legitimate code. R166 applies FIVE suppression rules before
 * emitting a finding:</p>
 *
 * <ul>
 *   <li><b>S1 (both-operands-const)</b>: if both operands are literal
 *       constants, the result is computable at compile time and
 *       the developer has explicitly written a constant. Suppress.</li>
 *   <li><b>S2 (predecessor-Branch overflow guard)</b>: if a
 *       predecessor's Branch on {@code (var LT MAX)} or
 *       {@code (var NE 0)} establishes a safe range, suppress.
 *       R162-style pipeline.</li>
 *   <li><b>S3 (post-sanitize via min/max macro)</b>: if the result
 *       is immediately clamped by a {@code BinaryOp(MIN/MAX)} or
 *       {@code ConditionalExpression ? :} with safe bounds, suppress.</li>
 *   <li><b>S4 (result cast to wider type)</b>: if the result is
 *       immediately cast to a wider type (e.g. {@code int x = a + b;
 *       size_t y = (size_t)x;}), the overflow is absorbed by the
 *       wider type. Suppress.</li>
 *   <li><b>S5 (result is unsigned)</b>: if either operand is
 *       unsigned, signed-overflow does not apply. Suppress.</li>
 *   <li><b>S6 (cross-block = unknown)</b>: any guard in a different
 *       block is silently ignored. R166 candidate.</li>
 * </ul>
 *
 * <h3>Why a new check (R166)?</h3>
 *
 * <p>R166 follows the R161 / R162 / R163 / R164 / R165 narrow-whitelist
 * pattern. R166 emits a dedicated CWE-190/191 tagged finding with
 * the UPPER_SNAKE_CASE ruleId convention. The detailed
 * {@code IntegerOverflowChecker} remains the source of Z3-enabled
 * analysis; R166 is a complementary narrow pattern that maps
 * cleanly to the 6 R160 catalog CVEs.</p>
 */
public final class IntegerOverflowNarrowChecker extends DfaChecker {

    /** Enable debug prints when -Dr166.debug=1. */
    private static final boolean DEBUG = "1".equals(
            System.getProperty("r166.debug"));

    /** Per function: pattern+op -> first offending instruction. */
    private final Map<TacFunction, Map<String, TacInstruction>> firstByFunction = new LinkedHashMap<>();

    public IntegerOverflowNarrowChecker() {
        // No fact kinds; pure pattern walk.
    }

    @Override public String id() { return "IntegerOverflowNarrow"; }

    @Override public String description() {
        return "CWE-190/CWE-191: integer overflow / underflow "
                + "(R166 narrow-whitelist, R160 catalog)";
    }

    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }

    @Override public Set<io.github.maijunsec.fathom.dfa.analyze.FactKind> readKinds() {
        return Set.of();
    }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        if (DEBUG) System.err.println("[R166-DEBUG] initFunction: " + fn.name());
        Map<String, TacInstruction> map = new LinkedHashMap<>();
        firstByFunction.put(fn, map);

        // Pre-compute predecessor-Branch overflow guards (R162-style).
        Map<TacBasicBlock, List<OverflowGuard>> guardsByBlock =
                collectOverflowGuardsByBlock(fn);

        for (TacBasicBlock block : fn.blocks()) {
            List<OverflowGuard> blockGuards =
                    guardsByBlock.getOrDefault(block, List.of());
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo) {
                    if (isArithmeticOp(bo.op())) {
                        if (isOverflowingBinop(bo, block, fn, blockGuards)) {
                            if (DEBUG) System.err.println("[R166-DEBUG]   overflow: " + bo);
                            map.putIfAbsent("A:binop:" + bo.op(), bo);
                        } else if (DEBUG) {
                            System.err.println("[R166-DEBUG]   suppressed: " + bo
                                    + " lhsConst=" + (bo.left() instanceof TacOperand.TacConst)
                                    + " rhsConst=" + (bo.right() instanceof TacOperand.TacConst));
                        }
                    } else if (bo.op() == BinaryOperator.SHL
                            || bo.op() == BinaryOperator.SHL_ASSIGN) {
                        // R273 pattern B: a left shift whose count is
                        // itself out of range.
                        if (isOverflowingShift(bo, block, fn, blockGuards)) {
                            if (DEBUG) System.err.println("[R166-DEBUG]   shift: " + bo);
                            map.putIfAbsent("B:shift:" + bo.op(), bo);
                        } else if (DEBUG) {
                            System.err.println("[R166-DEBUG]   shift suppressed: " + bo);
                        }
                    }
                } else if (ins instanceof TacInstruction.Cast ca) {
                    // R273 pattern C: an explicit narrowing conversion.
                    if (isNarrowingConversion(ca.targetType(), ca.source(),
                            block, fn)) {
                        if (DEBUG) System.err.println("[R166-DEBUG]   narrow: " + ca);
                        map.putIfAbsent("C:narrow", ca);
                    } else if (DEBUG) {
                        System.err.println("[R166-DEBUG]   narrow suppressed: " + ca);
                    }
                } else if (ins instanceof TacInstruction.Assign asg) {
                    // R273 pattern C: the implicit form - the target of
                    // the assignment is narrower than the value that is
                    // stored into it.
                    if (isNarrowingConversion(asg.target().type(), asg.source(),
                            block, fn)) {
                        if (DEBUG) System.err.println("[R166-DEBUG]   narrow assign: " + asg);
                        map.putIfAbsent("C:narrow", asg);
                    }
                }
            }
        }
    }

    /**
     * Returns true iff {@code bo} is a signed arithmetic op that
     * may overflow (attacker-controlled operand, no guard) and
     * none of the 5 suppression rules apply.
     */
    private boolean isOverflowingBinop(
            TacInstruction.BinaryOp bo, TacBasicBlock block, TacFunction fn,
            List<OverflowGuard> blockGuards) {
        // R269: the operands may be known constants even when the
        // definition chain runs through a merge Phi. That is the
        // Juliet "goodG2B" shape: the safety comes from the branch
        // being unreachable, so the value is only known once the
        // merge has been folded. The check is value-based, not
        // "is it a constant": a merged value that could overflow on
        // one of its paths must still be reported.
        if (IntegerOverflowChecker.arithmeticFitsInNarrowTarget(fn, bo)) {
            return false;
        }
        // S1: both operands are literal constants → compile-time
        // checkable; developer has written the overflow explicitly.
        // We also accept *transitive* const expressions: e.g.
        //   int a = HDR_SIZE;     // TacConst
        //   int b = MAX_BODY;     // TacConst
        //   int s = a + b;        // TacVar, but const-foldable
        //   int t = s + ALIGN;    // should be suppressed too
        if (isConstTransitive(bo.left(), block, fn)
                && isConstTransitive(bo.right(), block, fn)) {
            return false;
        }
        // At least one operand must be a non-const TacVar (so that
        // the value is attacker-controlled, not a compile-time
        // known quantity).
        boolean hasNonConstOperand =
                bo.left() instanceof TacOperand.TacVar
                || bo.right() instanceof TacOperand.TacVar;
        if (!hasNonConstOperand) return false;
        // S4: result is at a wider-than-int type (long, size_t,
        // unsigned, etc.). C arithmetic on wide types does not
        // overflow at the int level. This subsumes the old S5
        // (unsigned) since unsigned types are wider-or-equal.
        if (isImmediatelyCastToWider(bo, block, fn)) return false;
        // S3: result is immediately clamped by min/max macro.
        if (isImmediatelyClamped(bo, block, fn)) return false;
        // S2: predecessor-Branch overflow guard.
        for (OverflowGuard g : blockGuards) {
            if ((operandsMatch(g.var, bo.left())
                    || operandsMatch(g.var, bo.right()))
                    && g.op == BinaryOperator.LT) {
                return false;
            }
        }
        return true;
    }

    /** The three operators the original pattern asks about. */
    private static boolean isArithmeticOp(BinaryOperator op) {
        return op == BinaryOperator.PLUS
                || op == BinaryOperator.MINUS
                || op == BinaryOperator.MULT;
    }

    // ── R273: the arithmetic model beyond add / subtract / multiply ──

    /**
     * R273, pattern B: a left shift whose <em>count</em> is out of
     * range.
     *
     * <p>C leaves the result of {@code E1 << E2} undefined when
     * {@code E2} is negative or is greater than or equal to the
     * width of the promoted left operand.  That is a question about
     * the count, not about the value: {@code x << 3} can still lose
     * the top bits of {@code x}, but it is the standard "multiply by
     * eight" idiom and reporting every one of them would bury the
     * real defects.  So the count is what this pattern asks
     * about.</p>
     *
     * <p>Two shapes are reported:</p>
     * <ul>
     *   <li>the count is a constant that is negative or at/over the
     *       promoted width - the shift is undefined whatever the
     *       value being shifted is;</li>
     *   <li>the count is a value the engine cannot bound - it may be
     *       negative or at/over the width.</li>
     * </ul>
     *
     * <p>The second shape is where the real defect hides, and it is
     * kept free of false positives by the usual masks: a count that
     * is already bounded ({@code x << (n & 31)}) is not reported, and
     * a count that a predecessor branch has already bounded below
     * the width ({@code if (n < 32) x << n;}) is not reported
     * either.</p>
     */
    private boolean isOverflowingShift(
            TacInstruction.BinaryOp bo, TacBasicBlock block, TacFunction fn,
            List<OverflowGuard> blockGuards) {
        Integer width = promotedBitWidth(bo.left());
        if (width == null) return false;      // not an integer
        Long bound = countUpperBound(bo.right(), block, fn);
        if (bound != null) {
            return bound < 0 || bound >= width;
        }
        // The count is not a number the engine can bound: it may be
        // negative or at/over the width.
        if (!(bo.right() instanceof TacOperand.TacVar)) return false;
        for (OverflowGuard g : blockGuards) {
            if (operandsMatch(g.var, bo.right())
                    && (g.op == BinaryOperator.LT || g.op == BinaryOperator.LE)
                    && g.bound != null && g.bound <= width) {
                return false;
            }
        }
        return true;
    }

    /**
     * The largest value the shift count can take, or {@code null}
     * when the engine cannot work it out.
     *
     * <p>Only the shapes that <em>bound</em> the count are followed:
     * a literal, an assignment or a cast of one, and a bitwise AND
     * with a literal mask ({@code n & 31} is in {@code 0..31}).  A
     * modulo ({@code n % 32}) is deliberately not treated as a
     * bound: in C the result of a modulo may be negative.</p>
     */
    private Long countUpperBound(TacOperand op, TacBasicBlock block, TacFunction fn) {
        return countUpperBound(op, block, fn, new java.util.HashSet<>());
    }

    private Long countUpperBound(TacOperand op, TacBasicBlock block, TacFunction fn,
            java.util.Set<String> visited) {
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Number n) return n.longValue();
            return null;
        }
        if (!(op instanceof TacOperand.TacVar v)) return null;
        String key = v.name() + "_" + v.version();
        if (!visited.add(key)) return null;
        TacInstruction def = findSingleDefInBlock(block, v);
        if (def == null) def = findSingleDef(fn, v);
        if (def instanceof TacInstruction.Assign asg) {
            return countUpperBound(asg.source(), block, fn, visited);
        }
        if (def instanceof TacInstruction.Cast ca) {
            return countUpperBound(ca.source(), block, fn, visited);
        }
        if (def instanceof TacInstruction.BinaryOp bo) {
            if (bo.op() != BinaryOperator.BITAND) return null;
            Long l = countUpperBound(bo.left(), block, fn, visited);
            Long r = countUpperBound(bo.right(), block, fn, visited);
            if (l != null && r != null) return Math.min(l, r);
            if (l != null) return l;
            if (r != null) return r;
            return null;
        }
        return null;
    }

    /**
     * R273, pattern C: a conversion into a type that cannot hold the
     * value.
     *
     * <p>C keeps the value of a conversion when the target type can
     * represent it; when it cannot, the high bits are lost.  The
     * engine asks the question only where the answer can be
     * "yes":</p>
     *
     * <ul>
     *   <li>the value is signed and the target is signed - a
     *       conversion into an unsigned type is modular in C and
     *       loses nothing;</li>
     *   <li>the target is narrower than the value's type;</li>
     *   <li>the target is narrower than {@code int} - converting
     *       <em>into</em> {@code int} is how a programmer says "I
     *       know it fits", and that shape is far too common to
     *       report, while {@code short} and {@code char} lose more
     *       than half of the value;</li>
     *   <li>the value is not a compile-time constant - the
     *       developer wrote the number and can see the
     *       truncation;</li>
     *   <li>the value has not already been narrowed to something
     *       that fits - {@code (short)(char)l} cannot lose
     *       anything.</li>
     * </ul>
     */
    private boolean isNarrowingConversion(
            TacType targetType, TacOperand source,
            TacBasicBlock block, TacFunction fn) {
        Integer targetWidth = integerBitWidth(targetType);
        if (targetWidth == null) return false;
        if (targetWidth > 16) return false;          // into int or wider
        if (isBooleanType(targetType)) return false; // a flag, not a number
        Integer sourceWidth = integerBitWidth(source);
        if (sourceWidth == null) return false;
        if (sourceWidth <= targetWidth) return false; // not narrowing
        if (!isSignedType(source.type())) return false;
        if (!isSignedType(targetType)) return false;
        if (isConstTransitive(source, block, fn)) return false;
        if (isAlreadyBounded(source, block, fn, targetWidth)) return false;
        return true;
    }

    /**
     * Whether the value has already been narrowed to a type that fits
     * into the target - {@code (short)(char)l} cannot lose anything,
     * because the inner conversion already threw the high bits
     * away.
     */
    private boolean isAlreadyBounded(TacOperand op, TacBasicBlock block,
            TacFunction fn, int targetWidth) {
        return isAlreadyBounded(op, block, fn, targetWidth, new java.util.HashSet<>());
    }

    private boolean isAlreadyBounded(TacOperand op, TacBasicBlock block,
            TacFunction fn, int targetWidth, java.util.Set<String> visited) {
        if (!(op instanceof TacOperand.TacVar v)) return false;
        String key = v.name() + "_" + v.version();
        if (!visited.add(key)) return false;
        TacInstruction def = findSingleDefInBlock(block, v);
        if (def == null) def = findSingleDef(fn, v);
        if (def instanceof TacInstruction.Cast ca) {
            Integer w = integerBitWidth(ca.targetType());
            if (w != null && w <= targetWidth) return true;
            return isAlreadyBounded(ca.source(), block, fn, targetWidth, visited);
        }
        if (def instanceof TacInstruction.Assign asg) {
            return isAlreadyBounded(asg.source(), block, fn, targetWidth, visited);
        }
        return false;
    }

    /** The width of an integer type in bits, or null when the type is
     *  not an integer. */
    private static Integer integerBitWidth(TacType t) {
        if (!(t instanceof TacType.Primitive p)) return null;
        return switch (p.kind()) {
            case CHAR, SCHAR, UCHAR -> 8;
            case SHORT, USHORT, WCHAR, CHAR16 -> 16;
            case INT, UINT, CHAR32 -> 32;
            case LONG, ULONG, LONGLONG, ULONGLONG -> 64;
            case INT128 -> 128;
            default -> null;                       // bool and the floats
        };
    }

    /** The width of an integer operand's type in bits. */
    private static Integer integerBitWidth(TacOperand op) {
        if (op == null) return null;
        return integerBitWidth(op.type());
    }

    /**
     * The width of the type the operand is promoted to.  Anything
     * narrower than {@code int} is promoted to {@code int}, and that
     * is the width the shift count is measured against.
     */
    private static Integer promotedBitWidth(TacOperand op) {
        Integer w = integerBitWidth(op);
        if (w == null) return null;
        return w < 32 ? 32 : w;
    }

    /** Whether the type is a signed integer. */
    private static boolean isSignedType(TacType t) {
        if (!(t instanceof TacType.Primitive p)) return false;
        return switch (p.kind()) {
            case CHAR, SCHAR, SHORT, INT, LONG, LONGLONG, WCHAR -> true;
            default -> false;
        };
    }

    /** Whether the type is a boolean - a flag, not a number. */
    private static boolean isBooleanType(TacType t) {
        return t instanceof TacType.Primitive p && p.kind() == TacType.PrimitiveKind.BOOL;
    }

    /** S4: result of {@code bo} (or any of its operands) is already
     *  at a wider-than-int type (long, size_t, unsigned long, ...).
     *  In C, arithmetic on wide types does not overflow at the
     *  int level. */
    private boolean isImmediatelyCastToWider(
            TacInstruction.BinaryOp bo, TacBasicBlock block, TacFunction fn) {
        // Result is wider: target type is long / size_t.
        if (typeIsWider(bo.target())) return true;
        // Operand already promoted via upstream Cast to wider type.
        if (bo.left() instanceof TacOperand.TacVar lv
                && typeIsWider(lv)) return true;
        if (bo.right() instanceof TacOperand.TacVar rv
                && typeIsWider(rv)) return true;
        return false;
    }

    /**
     * R233: structural typeIsWider — replace the
     * {@code toString().toLowerCase().contains(...)} heuristic
     * (R222-era) with a structural instanceof / PrimitiveKind check
     * mirroring the Cwe191 R222 refactor. The new check covers:
     *
     * <ul>
     *   <li><b>Aggregate pointer-like types</b>:
     *       {@link TacType.Pointer}, {@link TacType.Reference},
     *       {@link TacType.Array}, {@link TacType.Struct},
     *       {@link TacType.Union}, {@link TacType.Function}.
     *       Pointer / array arithmetic is byte-level, not int-level;
     *       overflow concerns at this level are different.</li>
     *   <li><b>Wider primitive kinds</b>:
     *       {@code LONG} / {@code ULONG} / {@code LONGLONG} /
     *       {@code ULONGLONG} / {@code INT128} (the
     *       no-overflow-in-practice range for C / C++ programs
     *       without __builtin_mul_overflow-style explicit checks).
     *       {@code size_t} / {@code ssize_t} / {@code uintN_t} etc.
     *       are mapped to these primitives by R223 STANDARD_TYPEDEFS
     *       and by C23 exact-width typedefs, so the structural
     *       check covers them automatically.</li>
     * </ul>
     *
     * <p>Trade-off vs the old {@code contains("wide")} heuristic:
     * we lose the catch-all for user-defined typedefs whose name
     * contains {@code "wide"} (a custom {@code widesize_t} typedef
     * would no longer be suppressed). The trade is accepted: the
     * string-matching version was fragile (silently broke for new
     * primitive tags, e.g. R222 showed the same fragility in
     * Cwe191), and the structural version is JIT-devirtualizable.
     * Custom typedefs should declare their width via
     * {@code DeclSpecTranslator.STANDARD_TYPEDEFS} or a C23
     * exact-width typedef (covered by R223 / R234 carry-forward).</p>
     */
    private static boolean typeIsWider(TacOperand op) {
        if (op.type() == null) return false;
        TacType t = op.type();
        if (t instanceof TacType.Pointer || t instanceof TacType.Reference
                || t instanceof TacType.Array || t instanceof TacType.Struct
                || t instanceof TacType.Union || t instanceof TacType.Function) {
            return true;
        }
        if (t instanceof TacType.Primitive p) {
            switch (p.kind()) {
                case LONG: case ULONG:
                case LONGLONG: case ULONGLONG:
                case INT128:
                    return true;
                default:
                    return false;
            }
        }
        return false;
    }

    /**
     * S1-extension: is the operand (or its def chain) compile-time
     * known? Used to suppress {@code (const_a + const_b) + ALIGN}
     * style chained const expressions, where the intermediate
     * result is a TacVar but the leaves are all literal constants.
     */
    private static boolean isConstTransitive(
            TacOperand op, TacBasicBlock block, TacFunction fn) {
        return isConstTransitive(op, block, fn, new java.util.HashSet<>());
    }

    /**
     * R607: the def chain is walked with a visited set. When two
     * instructions define the SAME (name, version) pair the chain can
     * close a cycle ({@code i_0 -> j_0 -> i_0}) and the unbounded
     * recursion overflows the stack. A cycle degrades to "not a
     * compile-time constant", which is the conservative answer.
     */
    private static boolean isConstTransitive(
            TacOperand op, TacBasicBlock block, TacFunction fn,
            java.util.Set<String> visited) {
        if (op instanceof TacOperand.TacConst) return true;
        if (!(op instanceof TacOperand.TacVar v)) return false;
        String key = v.name() + "_" + v.version();
        if (!visited.add(key)) return false; // cycle in the def chain
        TacInstruction def = findSingleDefInBlock(block, v);
        if (def == null) {
            // Try cross-block (a const that propagated from a
            // parameter initializer or earlier block).
            def = findSingleDef(fn, v);
            if (def == null) return false;
        }
        if (def instanceof TacInstruction.Assign asg) {
            return isConstTransitive(asg.source(), block, fn, visited);
        }
        if (def instanceof TacInstruction.Cast ca) {
            return isConstTransitive(ca.source(), block, fn, visited);
        }
        if (def instanceof TacInstruction.BinaryOp bo) {
            return isConstTransitive(bo.left(), block, fn, visited)
                    && isConstTransitive(bo.right(), block, fn, visited);
        }
        return false;
    }

    /** S3: result of {@code bo} is checked in a Branch within the
     *  same block (e.g. `if (total < 0) return -1;`). We scan the
     *  block for a Branch whose condition's def chain involves
     *  the result. Allow intermediate renames / casts / binary
     *  defs (e.g. `binop_1 = total_0 < 0` between Assign and
     *  Branch). */
    private boolean isImmediatelyClamped(
            TacInstruction.BinaryOp bo, TacBasicBlock block, TacFunction fn) {
        for (TacInstruction ins : block.instructions()) {
            if (!(ins instanceof TacInstruction.Branch)) continue;
            TacInstruction.Branch br = (TacInstruction.Branch) ins;
            // Does the Branch's condition involve bo.target() (transitively)?
            if (branchChecksOperand(br, bo.target(), block, fn)) {
                return true;
            }
        }
        return false;
    }

    /** Does the Branch's condition involve {@code op} (transitively,
     *  via Assign / Cast / one-level BinaryOp def chain)? */
    private boolean branchChecksOperand(
            TacInstruction.Branch br, TacOperand op,
            TacBasicBlock block, TacFunction fn) {
        if (!(br.condition() instanceof TacOperand.TacVar cv)) return false;
        return reachesOperand(cv, op, block, 3);
    }

    /**
     * Walks the def chain of {@code cur} (BFS-style, depth-bounded)
     * and returns true if any reachable TacVar / BinaryOp operand
     * matches {@code target}. Assign and Cast are transparent
     * renames; BinaryOp recurses into its operand vars with the
     * remaining depth.
     */
    private boolean reachesOperand(
            TacOperand.TacVar cur, TacOperand target,
            TacBasicBlock block, int depth) {
        if (depth <= 0) return false;
        if (operandsMatch(cur, target)) return true;
        TacInstruction def = findSingleDefInBlock(block, cur);
        if (def == null) return false;
        if (def instanceof TacInstruction.Assign asg) {
            if (asg.source() instanceof TacOperand.TacVar srcV) {
                return reachesOperand(srcV, target, block, depth - 1);
            }
            return operandsMatch(asg.source(), target);
        }
        if (def instanceof TacInstruction.Cast ca) {
            if (ca.source() instanceof TacOperand.TacVar srcV) {
                return reachesOperand(srcV, target, block, depth - 1);
            }
            return operandsMatch(ca.source(), target);
        }
        if (def instanceof TacInstruction.BinaryOp bo) {
            if (operandsMatch(bo.left(), target)
                    || operandsMatch(bo.right(), target)) {
                return true;
            }
            // For comparison ops (LT/LE/GT/GE/EQ/NE), allow one
            // more level of recursion into operand vars.
            if (isComparisonOp(bo.op())) {
                if (bo.left() instanceof TacOperand.TacVar lv) {
                    if (reachesOperand(lv, target, block, depth - 1)) {
                        return true;
                    }
                }
                if (bo.right() instanceof TacOperand.TacVar rv) {
                    if (reachesOperand(rv, target, block, depth - 1)) {
                        return true;
                    }
                }
            }
            return false;
        }
        return false;
    }

    private static boolean isComparisonOp(BinaryOperator op) {
        return op == BinaryOperator.LT || op == BinaryOperator.LE
                || op == BinaryOperator.GT || op == BinaryOperator.GE
                || op == BinaryOperator.EQ || op == BinaryOperator.NE;
    }

    /** Block-scoped single-def lookup. */
    private static TacInstruction findSingleDefInBlock(
            TacBasicBlock block, TacOperand.TacVar v) {
        TacInstruction found = null;
        for (TacInstruction ins : block.instructions()) {
            if (ins instanceof TacInstruction.Assign asg
                    && asg.target().equals(v)) {
                if (found != null) return null;
                found = asg;
            } else if (ins instanceof TacInstruction.Cast ca
                    && ca.target().equals(v)) {
                if (found != null) return null;
                found = ca;
            } else if (ins instanceof TacInstruction.BinaryOp bo
                    && bo.target().equals(v)) {
                if (found != null) return null;
                found = bo;
            }
        }
        return found;
    }

    /** Does {@code ins} consume {@code op} as one of its inputs?
     *  Used to break the "immediately-after" scan when the result
     *  is used by a different instruction that doesn't clamp. */
    private static boolean consumesOperand(TacInstruction ins, TacOperand op) {
        if (ins instanceof TacInstruction.BinaryOp bo) {
            return operandsMatch(bo.left(), op)
                    || operandsMatch(bo.right(), op);
        }
        if (ins instanceof TacInstruction.UnaryOp uop) {
            return operandsMatch(uop.operand(), op);
        }
        if (ins instanceof TacInstruction.Cast ca) {
            return operandsMatch(ca.source(), op);
        }
        if (ins instanceof TacInstruction.Assign asg) {
            return operandsMatch(asg.source(), op);
        }
        if (ins instanceof TacInstruction.Load ld) {
            return operandsMatch(ld.address(), op);
        }
        if (ins instanceof TacInstruction.Store st) {
            return operandsMatch(st.value(), op);
        }
        if (ins instanceof TacInstruction.ArrayLoad al) {
            return operandsMatch(al.base(), op)
                    || operandsMatch(al.index(), op);
        }
        if (ins instanceof TacInstruction.ArrayStore as) {
            return operandsMatch(as.base(), op)
                    || operandsMatch(as.index(), op)
                    || operandsMatch(as.value(), op);
        }
        if (ins instanceof TacInstruction.Call call) {
            TacOperand ct = call.target();
            if (ct != null && operandsMatch(ct, op)) return true;
            return call.arguments().stream()
                    .anyMatch(a -> operandsMatch(a, op));
        }
        if (ins instanceof TacInstruction.Return ret) {
            return operandsMatch(ret.value(), op);
        }
        return false;
    }

    /** Pre-compute, for every block, the overflow guards from
     *  predecessor terminators. R162-style pipeline. */
    private Map<TacBasicBlock, List<OverflowGuard>> collectOverflowGuardsByBlock(TacFunction fn) {
        Map<TacBasicBlock, List<OverflowGuard>> result = new java.util.HashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            TacInstruction term = null;
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Branch) {
                    term = ins;
                }
            }
            if (!(term instanceof TacInstruction.Branch br)) continue;
            if (!(br.condition() instanceof TacOperand.TacVar condVar)) continue;
            TacInstruction condDef = findSingleDef(fn, condVar);
            if (!(condDef instanceof TacInstruction.BinaryOp bo)) continue;
            // Accept any Branch on a non-const < literal-const as
            // an overflow guard (covers `if (a < MAX)`, `if (a <
            // SIZE_MAX)`, etc.). We require the rhs to be a
            // literal const so the guard is meaningful.
            if (bo.op() != BinaryOperator.LT && bo.op() != BinaryOperator.LE) continue;
            TacOperand.TacVar var = (bo.left() instanceof TacOperand.TacVar lv) ? lv : null;
            TacOperand rhs = bo.right();
            if (var == null || !(rhs instanceof TacOperand.TacConst)) {
                var = (bo.right() instanceof TacOperand.TacVar rv) ? rv : null;
                rhs = bo.left();
                if (var == null || !(rhs instanceof TacOperand.TacConst)) continue;
            }
            TacBasicBlock trueTarget = findBlockByLabel(fn, br.trueLabel());
            TacBasicBlock falseTarget = findBlockByLabel(fn, br.falseLabel());
            OverflowGuard guard = new OverflowGuard(var, bo.op(),
                    rhs instanceof TacOperand.TacConst rc
                            ? constValue(rc) : null);
            if (trueTarget != null && trueTarget != block) {
                result.computeIfAbsent(trueTarget, k -> new java.util.ArrayList<>())
                        .add(guard);
            }
            if (falseTarget != null && falseTarget != block) {
                result.computeIfAbsent(falseTarget, k -> new java.util.ArrayList<>())
                        .add(guard);
            }
        }
        return result;
    }

    private static TacBasicBlock findBlockByLabel(TacFunction fn, String label) {
        if (label == null) return null;
        for (TacBasicBlock b : fn.blocks()) {
            if (label.equals(b.label())) return b;
        }
        return null;
    }

    /** The value of a literal constant operand, or null. */
    private static Long constValue(TacOperand op) {
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Number n) return n.longValue();
        }
        return null;
    }

    private static boolean operandsMatch(TacOperand a, TacOperand b) {
        if (a == null || b == null) return false;
        if (a == b) return true;
        if (a instanceof TacOperand.TacVar va
                && b instanceof TacOperand.TacVar vb) {
            return va.name().equals(vb.name()) && va.version() == vb.version();
        }
        return false;
    }

    private static TacInstruction findSingleDef(
            TacFunction fn, TacOperand.TacVar v) {
        TacInstruction found = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign asg
                        && asg.target().equals(v)) {
                    if (found != null) return null;
                    found = asg;
                } else if (ins instanceof TacInstruction.Cast ca
                        && ca.target().equals(v)) {
                    if (found != null) return null;
                    found = ca;
                } else if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.target().equals(v)) {
                    if (found != null) return null;
                    found = bo;
                }
            }
        }
        return found;
    }

    /** An overflow guard captured from a predecessor Branch
     *  terminator: {@code (var LT/LE const)}.  The bound is the
     *  constant the branch compared against, so that a consumer can
     *  tell a guard that actually settles the question from one that
     *  merely looks like a guard. */
    private record OverflowGuard(TacOperand.TacVar var, BinaryOperator op,
                                 Long bound) {}

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        Map<String, TacInstruction> map = firstByFunction.get(fn);
        if (map == null || map.isEmpty()) return;

        for (var entry : map.entrySet()) {
            String key = entry.getKey();
            TacInstruction ins = entry.getValue();
            String cve = "CVE-2025-27918";
            String describe;
            List<String> standards = new java.util.ArrayList<>();
            String msg;
            if (key.startsWith("B:")) {
                // R273 pattern B: the shift count is out of range.
                describe = "left shift count may be out of range: " + key;
                standards.add("cwe-190");
                msg = String.format(
                        "Integer overflow (%s) [R273 pattern B]", describe);
            } else if (key.startsWith("C:")) {
                // R273 pattern C: the conversion cannot hold the value.
                describe = "narrowing conversion may lose the high bits: " + key;
                standards.add("cwe-190");
                standards.add("cwe-681");
                standards.add("cwe-197");
                msg = String.format(
                        "Integer overflow (%s) [R273 pattern C]", describe);
            } else {
                describe = "integer overflow / underflow: " + key;
                standards.add("cwe-190");
                standards.add("cwe-191");
                standards.add("r160-catalog:" + cve.toLowerCase());
                msg = String.format(
                        "Integer overflow (%s) [R166 narrow-whitelist, R160 catalog %s]",
                        describe, cve);
            }

            Finding f = new Finding(
                    Finding.Kind.INTEGER_OVERFLOW,
                    defaultSeverity(),
                    msg,
                    fn,
                    ins,
                    null,
                    null,
                    "IntegerOverflowNarrow",
                    standards,
                    List.of()
            );
            reporter.report(f);
        }
    }
}
