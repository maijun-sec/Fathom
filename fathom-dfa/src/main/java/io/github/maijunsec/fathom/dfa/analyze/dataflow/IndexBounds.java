package io.github.maijunsec.fathom.dfa.analyze.dataflow;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * R338: "is this array index provably inside the array?"
 *
 * <p>Three narrow out-of-bounds rules answer that question - the buffer
 * error rule (CWE-119/121/122), the out-of-bounds read rule (CWE-125) and
 * the out-of-bounds write rule (CWE-787) - and each of them used to
 * answer it with its own private copy of the same machinery.  This class
 * is the one reader: it resolves the index to a constant (across blocks,
 * by SSA version), reads the array's element count, and computes the
 * bounds the <em>path condition</em> puts on the index at the access.</p>
 *
 * <h3>The path condition</h3>
 *
 * <p>The bounds are a forward data flow over the CFG:</p>
 * <ul>
 *   <li>every edge carries the facts that hold on it;</li>
 *   <li>a block's facts are the INTERSECTION of the facts of every
 *       incoming edge - a fact that holds on one path only is not a fact
 *       of the block;</li>
 *   <li>a branch contributes the facts of its condition on the true edge
 *       and the negated facts on the false edge.</li>
 * </ul>
 *
 * <p>Two shapes need more than a single comparison:</p>
 * <ul>
 *   <li><b>the short-circuit {@code &&}</b>: the front end lowers
 *       {@code a >= 0 && a < n} into a phi, and the phi says which side
 *       was taken - the reader resolves the phi and keeps the facts of
 *       the edge the phi's incoming came from;</li>
 *   <li><b>the constant index</b>: {@code i = 7;} in an earlier block is
 *       still the index's value at the access - the reader follows the
 *       SSA def chain across blocks.</li>
 * </ul>
 *
 * <p>"Not known" is never a verdict: the reader answers "provably in
 * bounds" or it does not answer at all.  A variable whose SSA version
 * has more than one definition carries no fact either - the front end
 * did not give us a value to reason about.</p>
 */
public final class IndexBounds {

    /** The inclusive bounds of one variable at one program point. */
    public record Bounds(Long lower, Long upper) {

        /** No bound at all. */
        public static final Bounds NONE = new Bounds(null, null);

        /**
         * The tighter of two bound sets; a null bound means "no bound".
         *
         * <p>The two ends are combined one at a time and never through a
         * conditional expression: a ternary over a {@code Long} and a
         * primitive {@code long} has the primitive type, so the
         * {@code Long} branch is unboxed - and unboxing a null bound
         * throws instead of answering "no bound".</p>
         */
        static Bounds tighter(Bounds a, Bounds b) {
            if (a == null) {
                return b == null ? NONE : b;
            }
            if (b == null) {
                return a;
            }
            return new Bounds(tighterLower(a.lower(), b.lower()),
                    tighterUpper(a.upper(), b.upper()));
        }

        /** The tighter lower bound: the larger one; null means "no bound". */
        private static Long tighterLower(Long a, Long b) {
            if (a == null) {
                return b;
            }
            if (b == null) {
                return a;
            }
            return a >= b ? a : b;
        }

        /** The tighter upper bound: the smaller one; null means "no bound". */
        private static Long tighterUpper(Long a, Long b) {
            if (a == null) {
                return b;
            }
            if (b == null) {
                return a;
            }
            return a <= b ? a : b;
        }

        /** True when the bounds contradict each other (nothing is known). */
        public boolean isEmpty() {
            if (lower != null && upper != null && lower > upper) {
                return true;
            }
            return lower == null && upper == null;
        }
    }

    private static final int MAX_DEF_HOPS = 16;
    private static final int MAX_FACT_DEPTH = 8;
    private static final int MAX_FLOW_ROUNDS = 32;

    private final TacFunction fn;
    private final Map<String, TacInstruction> defs = new HashMap<>();
    private final Set<String> ambiguous = new HashSet<>();
    private final Map<String, TacBasicBlock> byLabel = new HashMap<>();
    private final Map<TacInstruction, TacBasicBlock> blockOf = new HashMap<>();

    /** block -> variable key -> bounds that hold on EVERY path to the block. */
    private final Map<TacBasicBlock, Map<String, Bounds>> inFacts = new HashMap<>();
    private boolean factsComputed;

    private IndexBounds(TacFunction fn) {
        this.fn = fn;
        for (TacBasicBlock block : fn.blocks()) {
            byLabel.put(block.label(), block);
            for (TacInstruction ins : block.instructions()) {
                blockOf.put(ins, block);
            }
        }
        collectDefs();
    }

    /** The reader for one function. */
    public static IndexBounds forFunction(TacFunction fn) {
        return new IndexBounds(Objects.requireNonNull(fn, "fn"));
    }

    // ------------------------------------------------------------------
    // the def table
    // ------------------------------------------------------------------

    private void collectDefs() {
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand target = definedTarget(ins);
                if (!(target instanceof TacOperand.TacVar tv)) {
                    continue;
                }
                String key = key(tv);
                if (defs.containsKey(key)) {
                    // Two definitions of one SSA version: the front end
                    // did not give us a value, so the version carries no
                    // fact at all.
                    ambiguous.add(key);
                } else {
                    defs.put(key, ins);
                }
            }
        }
    }

    private static TacOperand definedTarget(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) {
            return a.target();
        }
        if (ins instanceof TacInstruction.Cast c) {
            return c.target();
        }
        if (ins instanceof TacInstruction.BinaryOp b) {
            return b.target();
        }
        if (ins instanceof TacInstruction.UnaryOp u) {
            return u.target();
        }
        if (ins instanceof TacInstruction.GetElementPtr g) {
            return g.target();
        }
        if (ins instanceof TacInstruction.Load l) {
            return l.target();
        }
        if (ins instanceof TacInstruction.Call c) {
            return c.target();
        }
        if (ins instanceof TacInstruction.Invoke i) {
            return i.target();
        }
        if (ins instanceof TacInstruction.Phi p) {
            return p.target();
        }
        if (ins instanceof TacInstruction.Alloca a) {
            return a.target();
        }
        if (ins instanceof TacInstruction.Alloc a) {
            return a.target();
        }
        return null;
    }

    private static String key(TacOperand.TacVar v) {
        return v.name() + "#" + v.version();
    }

    /** The unique definition of {@code v}, or null when there is not one. */
    private TacInstruction defOf(TacOperand.TacVar v) {
        String key = key(v);
        if (ambiguous.contains(key)) {
            return null;
        }
        return defs.get(key);
    }

    /** True when the SSA version of {@code v} has at most one definition. */
    private boolean uniqueVersion(TacOperand.TacVar v) {
        return !ambiguous.contains(key(v));
    }

    // ------------------------------------------------------------------
    // the two questions the three rules ask
    // ------------------------------------------------------------------

    /**
     * The number of elements of the array the access is on, or null when
     * the array's length is not a constant.
     */
    public Long elementCount(TacOperand base) {
        if (!(base instanceof TacOperand.TacVar bv)) {
            return null;
        }
        TacOperand cur = bv;
        Set<String> seen = new HashSet<>();
        for (int hop = 0; hop < MAX_DEF_HOPS; hop++) {
            if (!(cur instanceof TacOperand.TacVar cv)) {
                return null;
            }
            if (!seen.add(key(cv))) {
                return null;
            }
            TacInstruction def = defOf(cv);
            if (def instanceof TacInstruction.Alloca al) {
                TacType t = al.allocatedType();
                if (t instanceof TacType.Array arr && arr.length() > 0) {
                    return (long) arr.length();
                }
                return null;
            }
            if (def instanceof TacInstruction.Assign a
                    && a.source() instanceof TacOperand.TacVar src) {
                cur = src;
                continue;
            }
            if (def instanceof TacInstruction.Cast c
                    && c.source() instanceof TacOperand.TacVar src) {
                cur = src;
                continue;
            }
            return null;
        }
        return null;
    }

    /**
     * The value of the index when it is a constant, or null.  The SSA
     * def chain is followed across blocks: {@code i = 7;} in an earlier
     * block is still the index's value at the access.
     */
    public Long constantIndex(TacOperand index) {
        TacOperand cur = index;
        for (int hop = 0; hop < MAX_DEF_HOPS; hop++) {
            if (cur instanceof TacOperand.TacConst c) {
                return constValue(c);
            }
            if (!(cur instanceof TacOperand.TacVar cv)) {
                return null;
            }
            TacInstruction def = defOf(cv);
            if (def == null) {
                return null;
            }
            if (def instanceof TacInstruction.Assign a) {
                cur = a.source();
                continue;
            }
            if (def instanceof TacInstruction.Cast c) {
                cur = c.source();
                continue;
            }
            if (def instanceof TacInstruction.BinaryOp b
                    && (b.op() == BinaryOperator.PLUS
                        || b.op() == BinaryOperator.MINUS
                        || b.op() == BinaryOperator.MULT)) {
                Long l = constValue(b.left());
                Long r = constValue(b.right());
                if (l == null || r == null) {
                    return null;
                }
                switch (b.op()) {
                    case PLUS:
                        return l + r;
                    case MINUS:
                        return l - r;
                    default:
                        return l * r;
                }
            }
            return null;
        }
        return null;
    }

    /**
     * The bounds the path condition puts on the index at the given
     * block, or null when the path condition says nothing about it.
     */
    public Bounds boundsAt(TacBasicBlock block, TacOperand index) {
        if (block == null || !(index instanceof TacOperand.TacVar v)) {
            return null;
        }
        computeFacts();
        Map<String, Bounds> facts = inFacts.get(block);
        if (facts == null) {
            return null;
        }
        return facts.get(key(v));
    }

    /**
     * True when the access is provably inside the array: the index is a
     * constant inside the array, or the path condition bounds it inside
     * the array.
     */
    public boolean provenInBounds(TacOperand index, TacOperand base,
                                  TacBasicBlock block) {
        Long size = elementCount(base);
        if (size == null || size <= 0) {
            return false;
        }
        Long value = constantIndex(index);
        if (value != null) {
            return value >= 0 && value < size;
        }
        if (!(index instanceof TacOperand.TacVar v)) {
            return false;
        }
        Bounds b = boundsAt(block, v);
        if (b == null) {
            return false;
        }
        Long lo = b.lower();
        Long hi = b.upper();
        return lo != null && hi != null && lo >= 0 && hi < size;
    }

    // ------------------------------------------------------------------
    // the path condition
    // ------------------------------------------------------------------

    private void computeFacts() {
        if (factsComputed) {
            return;
        }
        factsComputed = true;
        for (TacBasicBlock block : fn.blocks()) {
            inFacts.put(block, new HashMap<>());
        }
        for (int round = 0; round < MAX_FLOW_ROUNDS; round++) {
            Map<TacBasicBlock, Map<TacBasicBlock, Map<String, Bounds>>> edges =
                    new HashMap<>();
            for (TacBasicBlock block : fn.blocks()) {
                Map<String, Bounds> blockFacts = inFacts.getOrDefault(block, Map.of());
                TacInstruction.Branch br = terminatorBranch(block);
                if (br == null) {
                    for (String succ : block.successors()) {
                        TacBasicBlock target = byLabel.get(succ);
                        if (target == null) {
                            continue;
                        }
                        edges.computeIfAbsent(target, k -> new HashMap<>())
                                .put(block, new HashMap<>(blockFacts));
                    }
                    continue;
                }
                TacBasicBlock trueTarget = byLabel.get(br.trueLabel());
                TacBasicBlock falseTarget = byLabel.get(br.falseLabel());
                if (trueTarget != null) {
                    Map<String, Bounds> facts = merge(blockFacts,
                            factsFrom(br.condition(), true));
                    edges.computeIfAbsent(trueTarget, k -> new HashMap<>())
                            .put(block, facts);
                }
                if (falseTarget != null) {
                    Map<String, Bounds> facts = merge(blockFacts,
                            factsFrom(br.condition(), false));
                    edges.computeIfAbsent(falseTarget, k -> new HashMap<>())
                            .put(block, facts);
                }
            }
            Map<TacBasicBlock, Map<String, Bounds>> next = new HashMap<>();
            for (TacBasicBlock block : fn.blocks()) {
                next.put(block, new HashMap<>());
            }
            for (Map.Entry<TacBasicBlock, Map<TacBasicBlock, Map<String, Bounds>>> e
                    : edges.entrySet()) {
                Map<String, Bounds> merged = null;
                for (Map<String, Bounds> edge : e.getValue().values()) {
                    merged = merged == null ? new HashMap<>(edge) : intersect(merged, edge);
                }
                if (merged != null) {
                    next.put(e.getKey(), merged);
                }
            }
            if (next.equals(inFacts)) {
                return;
            }
            inFacts.clear();
            inFacts.putAll(next);
        }
    }

    private static TacInstruction.Branch terminatorBranch(TacBasicBlock block) {
        TacInstruction branch = null;
        for (TacInstruction ins : block.instructions()) {
            if (ins instanceof TacInstruction.Branch br) {
                branch = br;
            }
        }
        return (TacInstruction.Branch) branch;
    }

    /** Both fact sets hold: the tighter bounds win. */
    private static Map<String, Bounds> merge(Map<String, Bounds> a,
                                             Map<String, Bounds> b) {
        Map<String, Bounds> out = new HashMap<>(a);
        for (Map.Entry<String, Bounds> e : b.entrySet()) {
            Bounds merged = Bounds.tighter(out.get(e.getKey()), e.getValue());
            if (merged.isEmpty()) {
                out.remove(e.getKey());
            } else {
                out.put(e.getKey(), merged);
            }
        }
        return out;
    }

    /**
     * Both fact sets have to hold: a variable that one of them says
     * nothing about is not bounded at all.
     */
    private static Map<String, Bounds> intersect(Map<String, Bounds> a,
                                                  Map<String, Bounds> b) {
        Map<String, Bounds> out = new HashMap<>();
        for (Map.Entry<String, Bounds> e : a.entrySet()) {
            Bounds other = b.get(e.getKey());
            if (other == null) {
                continue;
            }
            Bounds merged = Bounds.tighter(e.getValue(), other);
            if (!merged.isEmpty()) {
                out.put(e.getKey(), merged);
            }
        }
        return out;
    }

    // ------------------------------------------------------------------
    // what a condition implies
    // ------------------------------------------------------------------

    private Map<String, Bounds> factsFrom(TacOperand condition, boolean truth) {
        Map<String, Bounds> out = new HashMap<>();
        collectFacts(condition, truth, out, 0);
        return out;
    }

    private void collectFacts(TacOperand condition, boolean truth,
                              Map<String, Bounds> out, int depth) {
        if (depth > MAX_FACT_DEPTH) {
            return;
        }
        if (condition instanceof TacOperand.TacConst) {
            // A constant condition carries no variable fact.
            return;
        }
        if (!(condition instanceof TacOperand.TacVar v)) {
            return;
        }
        TacInstruction def = defOf(v);
        if (def == null) {
            return;
        }
        if (def instanceof TacInstruction.BinaryOp bo) {
            collectBinaryFacts(bo, truth, out, depth);
            return;
        }
        if (def instanceof TacInstruction.Phi phi) {
            collectPhiFacts(phi, truth, out, depth);
            return;
        }
        if (def instanceof TacInstruction.Cast ca) {
            collectFacts(ca.source(), truth, out, depth + 1);
            return;
        }
        if (def instanceof TacInstruction.UnaryOp uo) {
            if (uo.op() == io.github.maijunsec.fathom.tac.ir.UnaryOperator.NOT) {
                collectFacts(uo.operand(), !truth, out, depth + 1);
            }
            return;
        }
        if (def instanceof TacInstruction.Assign a) {
            collectFacts(a.source(), truth, out, depth + 1);
        }
    }

    private void collectBinaryFacts(TacInstruction.BinaryOp bo, boolean truth,
                                    Map<String, Bounds> out, int depth) {
        BinaryOperator op = bo.op();
        if (op == BinaryOperator.LOGICAL_AND) {
            if (!truth) {
                // "a && b" is false says nothing about a or b.
                return;
            }
            Map<String, Bounds> left = new HashMap<>();
            collectFacts(bo.left(), true, left, depth + 1);
            Map<String, Bounds> right = new HashMap<>();
            collectFacts(bo.right(), true, right, depth + 1);
            mergeInto(out, left);
            mergeInto(out, right);
            return;
        }
        if (op == BinaryOperator.BITAND
                && isBooleanExpr(bo.left()) && isBooleanExpr(bo.right())) {
            if (!truth) {
                return;
            }
            Map<String, Bounds> left = new HashMap<>();
            collectFacts(bo.left(), true, left, depth + 1);
            Map<String, Bounds> right = new HashMap<>();
            collectFacts(bo.right(), true, right, depth + 1);
            mergeInto(out, left);
            mergeInto(out, right);
            return;
        }
        // A boolean-valued expression compared against zero.
        if ((op == BinaryOperator.NE || op == BinaryOperator.EQ)) {
            if (isZero(bo.right()) && isBooleanExpr(bo.left())) {
                boolean inner = (op == BinaryOperator.NE) == truth;
                collectFacts(bo.left(), inner, out, depth + 1);
                return;
            }
            if (isZero(bo.left()) && isBooleanExpr(bo.right())) {
                boolean inner = (op == BinaryOperator.NE) == truth;
                collectFacts(bo.right(), inner, out, depth + 1);
                return;
            }
        }
        // A plain comparison of a variable against a constant.
        TacOperand.TacVar varSide = null;
        Long constSide = null;
        BinaryOperator flipped = op;
        if (bo.left() instanceof TacOperand.TacVar lv && constOf(bo.right()) != null) {
            varSide = lv;
            constSide = constOf(bo.right());
        } else if (bo.right() instanceof TacOperand.TacVar rv
                && constOf(bo.left()) != null) {
            varSide = rv;
            constSide = constOf(bo.left());
            flipped = flip(op);
        } else {
            return;
        }
        Bounds bounds = comparisonBounds(flipped, constSide, truth);
        if (bounds == null || bounds.isEmpty()) {
            return;
        }
        putBound(out, varSide, bounds);
    }

    /**
     * The phi's value is the condition.  On the true edge the phi holds a
     * true value, so the incoming it took is one of the candidates that
     * can be true.  When exactly one candidate can carry that value, the
     * reader knows which edge the function came in on - and with it the
     * facts of that edge.
     */
    private void collectPhiFacts(TacInstruction.Phi phi, boolean truth,
                                 Map<String, Bounds> out, int depth) {
        List<TacInstruction.Phi.Incoming> candidates = new ArrayList<>();
        for (TacInstruction.Phi.Incoming inc : phi.incoming()) {
            TacOperand src = inc.source();
            boolean knownFalse = isZero(src);
            boolean knownTrue = isNonZero(src);
            if (truth ? !knownFalse : !knownTrue) {
                candidates.add(inc);
            }
        }
        if (candidates.size() != 1) {
            return;
        }
        TacInstruction.Phi.Incoming inc = candidates.get(0);
        Map<String, Bounds> facts = new HashMap<>();
        collectFacts(inc.source(), truth, facts, depth + 1);
        TacBasicBlock phiBlock = blockOf.get(phi);
        TacBasicBlock pred = byLabel.get(inc.predecessorLabel());
        if (phiBlock != null && pred != null) {
            mergeInto(facts, edgeFactsOf(pred, phiBlock, depth + 1));
        }
        mergeInto(out, facts);
    }

    /**
     * The facts that hold on the edge {@code pred -> succ}, computed
     * from the round's own block facts: the facts of the predecessor
     * plus the facts its branch contributes on that edge.
     */
    private Map<String, Bounds> edgeFactsOf(TacBasicBlock pred, TacBasicBlock succ,
                                             int depth) {
        Map<String, Bounds> facts = new HashMap<>(
                inFacts.getOrDefault(pred, Map.of()));
        if (depth > MAX_FACT_DEPTH) {
            return facts;
        }
        TacInstruction.Branch br = terminatorBranch(pred);
        if (br == null) {
            return facts;
        }
        if (succ.label().equals(br.trueLabel())) {
            mergeInto(facts, factsFrom(br.condition(), true));
        } else if (succ.label().equals(br.falseLabel())) {
            mergeInto(facts, factsFrom(br.condition(), false));
        }
        return facts;
    }

    private static void mergeInto(Map<String, Bounds> out, Map<String, Bounds> in) {
        for (Map.Entry<String, Bounds> e : in.entrySet()) {
            Bounds merged = Bounds.tighter(out.get(e.getKey()), e.getValue());
            if (merged.isEmpty()) {
                out.remove(e.getKey());
            } else {
                out.put(e.getKey(), merged);
            }
        }
    }

    private void putBound(Map<String, Bounds> out, TacOperand.TacVar v, Bounds bounds) {
        if (!uniqueVersion(v)) {
            return;
        }
        String key = key(v);
        Bounds merged = Bounds.tighter(out.get(key), bounds);
        if (merged.isEmpty()) {
            out.remove(key);
        } else {
            out.put(key, merged);
        }
    }

    /** The bounds a comparison implies, or null when it implies none. */
    private static Bounds comparisonBounds(BinaryOperator op, long value,
                                           boolean truth) {
        switch (op) {
            case LT:
                return truth ? new Bounds(null, value - 1) : new Bounds(value, null);
            case LE:
                return truth ? new Bounds(null, value) : new Bounds(value + 1, null);
            case GT:
                return truth ? new Bounds(value + 1, null) : new Bounds(null, value);
            case GE:
                return truth ? new Bounds(value, null) : new Bounds(null, value - 1);
            case EQ:
                return truth ? new Bounds(value, value) : null;
            case NE:
                return truth ? null : new Bounds(value, value);
            default:
                return null;
        }
    }

    private static BinaryOperator flip(BinaryOperator op) {
        switch (op) {
            case LT:
                return BinaryOperator.GT;
            case LE:
                return BinaryOperator.GE;
            case GT:
                return BinaryOperator.LT;
            case GE:
                return BinaryOperator.LE;
            default:
                return op;
        }
    }

    /** True when the operand's value is a boolean (0 or 1). */
    private boolean isBooleanExpr(TacOperand operand) {
        if (operand instanceof TacOperand.TacConst c) {
            Long v = constValue(c);
            return v != null && (v == 0L || v == 1L);
        }
        if (!(operand instanceof TacOperand.TacVar v)) {
            return false;
        }
        TacInstruction def = defOf(v);
        if (!(def instanceof TacInstruction.BinaryOp bo)) {
            return false;
        }
        BinaryOperator op = bo.op();
        if (op == BinaryOperator.LT || op == BinaryOperator.LE
                || op == BinaryOperator.GT || op == BinaryOperator.GE
                || op == BinaryOperator.EQ || op == BinaryOperator.NE) {
            // A comparison is boolean unless it compares a pointer with
            // zero - still boolean, the value is 0 or 1 either way.
            return true;
        }
        if ((op == BinaryOperator.NE || op == BinaryOperator.EQ)
                && isZero(bo.right()) && bo.left() instanceof TacOperand.TacVar inner) {
            return isBooleanExpr(inner);
        }
        return false;
    }

    private static boolean isZero(TacOperand operand) {
        Long v = constOf(operand);
        return v != null && v == 0L;
    }

    private static boolean isNonZero(TacOperand operand) {
        Long v = constOf(operand);
        return v != null && v != 0L;
    }

    private static Long constOf(TacOperand operand) {
        if (operand instanceof TacOperand.TacConst c) {
            return constValue(c);
        }
        return null;
    }

    private static Long constValue(TacOperand operand) {
        if (!(operand instanceof TacOperand.TacConst c)) {
            return null;
        }
        Object v = c.value();
        if (v instanceof Number n) {
            return n.longValue();
        }
        if (v instanceof Character ch) {
            return (long) (int) ch;
        }
        if (v instanceof Boolean b) {
            return b ? 1L : 0L;
        }
        return null;
    }
}
