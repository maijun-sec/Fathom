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

import java.util.List;
import java.util.Objects;

/**
 * A single three-address-code instruction. Every concrete instruction is a
 * {@code record} so we get value equality, structural {@code toString()},
 * and (with Java 21+) pattern matching for free.
 */
public sealed interface TacInstruction extends java.io.Serializable
        permits TacInstruction.Assign,
                TacInstruction.Alloca,
                TacInstruction.BinaryOp,
                TacInstruction.UnaryOp,
                TacInstruction.Cast,
                TacInstruction.Load,
                TacInstruction.Store,
                TacInstruction.GetElementPtr,
                TacInstruction.ExtractValue,
                TacInstruction.InsertValue,
                TacInstruction.MemberLoad,
                TacInstruction.MemberStore,
                TacInstruction.ArrayLoad,
                TacInstruction.ArrayStore,
                TacInstruction.Call,
                TacInstruction.Invoke,
                TacInstruction.Alloc,
                TacInstruction.Free,
                TacInstruction.Fence,
                TacInstruction.AtomicLoad,
                TacInstruction.AtomicStore,
                TacInstruction.AtomicRMW,
                TacInstruction.AtomicCmpXchg,
                TacInstruction.VAStart,
                TacInstruction.VAArg,
                TacInstruction.VAEnd,
                TacInstruction.VariadicCall,
                TacInstruction.Label,
                TacInstruction.Goto,
                TacInstruction.Branch,
                TacInstruction.Return,
                TacInstruction.Switch,
                TacInstruction.LandingPad,
                TacInstruction.Resume,
                TacInstruction.Phi,
                TacInstruction.LoopPhi,
                TacInstruction.Nop,
                TacInstruction.Comment {

    static void requireVar(String label, TacOperand op) {
        if (!(op instanceof TacOperand.TacVar)) {
            throw new IllegalArgumentException(label + " must be a TacVar, was " + op);
        }
    }

    record Assign(TacOperand target, TacOperand source) implements TacInstruction {
        public Assign { requireVar("Assign.target", target); }
        @Override public String toString() { return target + " = " + source; }
    }

    record Alloca(TacOperand.TacVar target, TacType allocatedType,
                  String name, int alignment, boolean staticLocal) implements TacInstruction {
        public Alloca {
            if (allocatedType == null) throw new IllegalArgumentException("allocatedType");
            if (alignment < 0) throw new IllegalArgumentException("alignment");
        }
        @Override public String toString() {
            return target + " = alloca " + allocatedType + (name == null ? "" : ", " + name);
        }
    }

    record BinaryOp(TacOperand target, BinaryOperator op,
                    TacOperand left, TacOperand right) implements TacInstruction {
        public BinaryOp {
            requireVar("BinaryOp.target", target);
            Objects.requireNonNull(op, "BinaryOp.op");
        }
        @Override public String toString() {
            return target + " = " + left + " " + op.symbol + " " + right;
        }
    }

    record UnaryOp(TacOperand target, UnaryOperator op,
                   TacOperand operand) implements TacInstruction {
        public UnaryOp {
            requireVar("UnaryOp.target", target);
            Objects.requireNonNull(op, "UnaryOp.op");
        }
        @Override public String toString() {
            return target + " = " + op.symbol + " " + operand;
        }
    }

    record Cast(TacOperand target, TacType targetType, TacOperand source) implements TacInstruction {
        public Cast { requireVar("Cast.target", target); }
        @Override public String toString() {
            String t = targetType == null ? "?" : targetType.toString();
            return target + " = (" + t + ") " + source;
        }
    }

    record Load(TacOperand target, TacOperand address) implements TacInstruction {
        public Load { requireVar("Load.target", target); }
        @Override public String toString() { return target + " = *(" + address + ")"; }
    }

    record Store(TacOperand address, TacOperand value) implements TacInstruction {
        public Store { Objects.requireNonNull(address, "Store.address"); }
        @Override public String toString() { return "*(" + address + ") = " + value; }
    }

    record GetElementPtr(TacOperand.TacVar target, TacOperand base,
                         List<TacOperand> indices, TacType resultType) implements TacInstruction {
        public GetElementPtr {
            requireVar("GetElementPtr.target", target);
            if (indices == null || indices.isEmpty())
                throw new IllegalArgumentException("indices must be non-empty");
            indices = List.copyOf(indices);
        }
        @Override public String toString() {
            StringBuilder sb = new StringBuilder();
            sb.append(target).append(" = gep ").append(base);
            for (TacOperand idx : indices) sb.append(", ").append(idx);
            return sb.toString();
        }
    }

    /**
     * R281: a read of one member of an aggregate.
     *
     * <p>The member is addressed by its <em>ordinal</em> — its position in
     * the owner's member list.  When the owner's layout is known the
     * ordinal says which member it is; when it is not, the ordinal is a
     * synthetic position that identifies the member only inside this
     * translation unit, and nothing about it says what the member
     * <em>is</em>.</p>
     *
     * <p>The name is carried here so a consumer can tell a member
     * <em>function</em> apart from a data member.  That distinction is
     * what a C++ container flow needs: {@code v.push_back(x)} and
     * {@code v.back()} are member reads whose results are elements of
     * the container, while {@code v.count} is a data member whose result
     * is not.</p>
     *
     * @param memberName the name of the member that was read, or
     *                   {@code null} when the read has no name to give
     */
    record ExtractValue(TacOperand.TacVar target, TacOperand aggregate,
                        List<Integer> indices, String memberName)
            implements TacInstruction {
        public ExtractValue {
            requireVar("ExtractValue.target", target);
            if (indices == null || indices.isEmpty())
                throw new IllegalArgumentException("indices must be non-empty");
            indices = List.copyOf(indices);
            if (memberName != null && memberName.isEmpty()) memberName = null;
        }
        /** A read whose member has no name. */
        public ExtractValue(TacOperand.TacVar target, TacOperand aggregate,
                            List<Integer> indices) {
            this(target, aggregate, indices, null);
        }
        @Override public String toString() {
            StringBuilder sb = new StringBuilder();
            sb.append(target).append(" = extractvalue ").append(aggregate);
            for (Integer i : indices) sb.append(", ").append(i);
            return sb.toString();
        }
    }

    record InsertValue(TacOperand.TacVar target, TacOperand aggregate,
                       TacOperand value, List<Integer> indices) implements TacInstruction {
        public InsertValue {
            requireVar("InsertValue.target", target);
            if (indices == null || indices.isEmpty())
                throw new IllegalArgumentException("indices must be non-empty");
            indices = List.copyOf(indices);
        }
        @Override public String toString() {
            StringBuilder sb = new StringBuilder();
            sb.append(target).append(" = insertvalue ").append(aggregate).append(", ").append(value);
            for (Integer i : indices) sb.append(", ").append(i);
            return sb.toString();
        }
    }

    record MemberLoad(TacOperand target, TacOperand base, String field) implements TacInstruction {
        public MemberLoad {
            requireVar("MemberLoad.target", target);
            Objects.requireNonNull(field, "MemberLoad.field");
        }
        @Override public String toString() { return target + " = " + base + "." + field; }
    }

    record MemberStore(TacOperand base, String field, TacOperand value) implements TacInstruction {
        public MemberStore { Objects.requireNonNull(field, "MemberStore.field"); }
        @Override public String toString() { return base + "." + field + " = " + value; }
    }

    record ArrayLoad(TacOperand target, TacOperand base, TacOperand index) implements TacInstruction {
        public ArrayLoad { requireVar("ArrayLoad.target", target); }
        @Override public String toString() { return target + " = " + base + "[" + index + "]"; }
    }

    record ArrayStore(TacOperand base, TacOperand index, TacOperand value) implements TacInstruction {
        public ArrayStore { Objects.requireNonNull(base, "ArrayStore.base"); }
        @Override public String toString() { return base + "[" + index + "] = " + value; }
    }

    /**
     * A call.
     *
     * <p>R237: {@code receiver} carries the object a C++ member call is
     * made on.  It is deliberately <em>not</em> one of the arguments:
     * the sink families recognise their arguments by position, and a
     * member call and a free function of the same name do not agree on
     * those positions.  The receiver is a channel of its own, and
     * {@code null} for an ordinary call.</p>
     */
    record Call(TacOperand target, TacOperand function, List<TacOperand> arguments,
                TacOperand receiver) implements TacInstruction {
        public Call {
            if (target != null) requireVar("Call.target", target);
            Objects.requireNonNull(function, "Call.function");
            arguments = List.copyOf(arguments);
        }
        /** A call without a receiver - the ordinary shape. */
        public Call(TacOperand target, TacOperand function, List<TacOperand> arguments) {
            this(target, function, arguments, null);
        }
        @Override public String toString() {
            StringBuilder sb = new StringBuilder();
            if (target != null) sb.append(target).append(" = ");
            sb.append(function).append('(');
            for (int i = 0; i < arguments.size(); i++) {
                if (i > 0) sb.append(", ");
                sb.append(arguments.get(i));
            }
            sb.append(')');
            if (receiver != null) {
                sb.append(" [this=").append(receiver).append(']');
            }
            return sb.toString();
        }
    }

    record Invoke(TacOperand target, TacOperand function,
                  List<TacOperand> arguments, String normalLabel,
                  String unwindLabel) implements TacInstruction {
        public Invoke {
            if (target != null) requireVar("Invoke.target", target);
            Objects.requireNonNull(function, "Invoke.function");
            Objects.requireNonNull(normalLabel, "Invoke.normalLabel");
            Objects.requireNonNull(unwindLabel, "Invoke.unwindLabel");
            arguments = List.copyOf(arguments);
        }
        @Override public String toString() {
            StringBuilder sb = new StringBuilder();
            if (target != null) sb.append(target).append(" = ");
            sb.append("invoke ").append(function).append('(');
            for (int i = 0; i < arguments.size(); i++) {
                if (i > 0) sb.append(", ");
                sb.append(arguments.get(i));
            }
            sb.append(") normal=").append(normalLabel).append(" unwind=").append(unwindLabel);
            return sb.toString();
        }
    }

    record LandingPad(TacOperand.TacVar target, String label,
                      List<CatchClause> clauses) implements TacInstruction {
        public LandingPad {
            requireVar("LandingPad.target", target);
            Objects.requireNonNull(label, "LandingPad.label");
            clauses = List.copyOf(clauses);
        }
        @Override public String toString() {
            StringBuilder sb = new StringBuilder("landingpad ").append(target);
            for (CatchClause c : clauses) {
                sb.append(" catch(").append(c.exceptionType()).append(" -> ").append(c.handlerLabel()).append(")");
            }
            return sb.toString();
        }
    }

    /**
     * R620: the clause of a {@link LandingPad}. Marked serializable so a
     * TAC program that contains a landing pad survives the Java-native
     * serialization used by {@code InMemoryGlobalTACStore} (and hence the
     * on-disk TAC store).
     */
    record CatchClause(TacType exceptionType, String handlerLabel)
            implements java.io.Serializable {
        public CatchClause {
            Objects.requireNonNull(handlerLabel, "CatchClause.handlerLabel");
        }
    }

    record Resume() implements TacInstruction {
        @Override public String toString() { return "resume"; }
    }

    /**
     * R370: an allocation.
     *
     * <p>{@code placement} is the operand of the <em>placement
     * argument</em> of a placement new ({@code new (buf) T}).  Such an
     * allocation builds the object <em>inside</em> a buffer the caller
     * supplies: it allocates nothing, so the memory the object lives in
     * is the buffer's memory.  The front end used to drop the placement
     * argument, and the allocation then looked exactly like a plain
     * {@code new T} - so an analysis could not tell "the object is on
     * the heap" from "the object sits in a stack buffer", and a release
     * of the latter stayed silent.</p>
     *
     * <p>A {@code null} placement means <em>no placement argument</em>:
     * the front end read the new-expression and there was none.  It is
     * not "not known" - a front end that cannot read the placement
     * (the clang side, whose sidecar turns the placement into an
     * ordinary constructor argument) does not put one in the IR either,
     * and the analysis then treats the allocation as a plain one, which
     * is the conservative reading (it can only lose a finding, never
     * manufacture one).</p>
     *
     * <p>R456: {@code valueInitialised} says whether the allocation
     * gave its ELEMENTS a value.  C++ has two spellings and they mean
     * different things: {@code new int[10]} <em>default-initialises</em>
     * the elements (a scalar element's value is indeterminate), while
     * {@code new int[10]()} <em>value-initialises</em> them (a scalar
     * element is zero).  The front end could tell the two apart - CDT's
     * DOM has the new-initializer for one and not for the other - but
     * it dropped the fact, so the two spellings reached the analysis
     * as the same instruction and a value-initialised array could not
     * be told from an uninitialised one.</p>
     *
     * <p>The value is three-valued on purpose.  {@link Boolean#TRUE}
     * means "the elements were given a value"; {@link Boolean#FALSE}
     * means "they were not" (default-initialised); {@code null} means
     * <em>not known</em> - a front end that cannot read the fact (the
     * clang side, whose sidecar does not carry it) leaves it null, and
     * an analysis that treats "not known" as "not initialised" would
     * manufacture findings on programs it cannot read.  "Not known" is
     * not a guess.</p>
     */
    record Alloc(TacOperand target, String typeName, List<TacOperand> ctorArgs,
                 TacOperand placement, Boolean valueInitialised)
            implements TacInstruction {
        public Alloc {
            requireVar("Alloc.target", target);
            Objects.requireNonNull(typeName, "Alloc.typeName");
            ctorArgs = List.copyOf(ctorArgs);
        }
        /** Backward-compatible constructor: no placement argument. */
        public Alloc(TacOperand target, String typeName, List<TacOperand> ctorArgs) {
            this(target, typeName, ctorArgs, null, null);
        }
        /**
         * Backward-compatible constructor: a placement argument but no
         * initialiser fact (the fact did not exist before R456).
         */
        public Alloc(TacOperand target, String typeName, List<TacOperand> ctorArgs,
                     TacOperand placement) {
            this(target, typeName, ctorArgs, placement, null);
        }
        /**
         * True when the object is built inside a buffer the caller
         * supplies.
         */
        public boolean isPlacement() { return placement != null; }
        /**
         * R456: were the elements given a value?
         *
         * <p>★ {@code false} means EITHER "no" or "not known" - a reader
         * that wants the answer itself must ask the three-valued
         * {@link #valueInitialised()}, because a {@code false} there
         * means "the elements were NOT given a value" (which is a
         * finding) while a {@code null} means "not known" (which is
         * not).</p>
         */
        public boolean isValueInitialised() {
            return Boolean.TRUE.equals(valueInitialised);
        }
        /**
         * R456: did the front end read the initialiser fact at all?
         */
        public boolean valueInitialisedKnown() { return valueInitialised != null; }
        @Override public String toString() {
            StringBuilder sb = new StringBuilder();
            sb.append(target).append(" = new ");
            if (placement != null) sb.append('(').append(placement).append(") ");
            sb.append(typeName).append('(');
            for (int i = 0; i < ctorArgs.size(); i++) {
                if (i > 0) sb.append(", ");
                sb.append(ctorArgs.get(i));
            }
            return sb.append(')').toString();
        }
    }

    /**
     * R291: a deallocation.
     *
     * <p>{@code arrayForm} is {@link Boolean#TRUE} for {@code delete[]},
     * {@link Boolean#FALSE} for {@code delete}, and {@code null} when
     * the form could not be read.  The form is what tells a scalar
     * {@code new T} apart from an array {@code new T[]} at the
     * deallocation site, and the two do not match: C++ requires
     * {@code delete} for the former and {@code delete[]} for the
     * latter.  Before R291 the bracket was dropped on the floor, so
     * the mismatch was invisible to the analysis.</p>
     *
     * <p>A {@code null} form means "not known", not "scalar": the
     * analysis then treats the release as compatible with every
     * allocation form, because a wrong guess would report a correct
     * program.</p>
     */
    record Free(TacOperand operand, Boolean arrayForm) implements TacInstruction {
        public Free { Objects.requireNonNull(operand, "Free.operand"); }
        /** Backward-compatible constructor: the form is not known. */
        public Free(TacOperand operand) { this(operand, null); }
        /** True for {@code delete[]}, false for {@code delete} and for an unknown form. */
        public boolean isArrayForm() { return Boolean.TRUE.equals(arrayForm); }
        /** True when the form could be read. */
        public boolean isFormKnown() { return arrayForm != null; }
        @Override public String toString() {
            if (arrayForm == null) return "delete(?) " + operand;
            return (arrayForm ? "delete[] " : "delete ") + operand;
        }
    }

    record VAStart(TacOperand vaList) implements TacInstruction {
        public VAStart { Objects.requireNonNull(vaList, "VAStart.vaList"); }
        @Override public String toString() { return "va_start " + vaList; }
    }

    record VAArg(TacOperand.TacVar target, TacOperand vaList,
                 TacType requestedType) implements TacInstruction {
        public VAArg {
            requireVar("VAArg.target", target);
            Objects.requireNonNull(vaList, "VAArg.vaList");
            Objects.requireNonNull(requestedType, "VAArg.requestedType");
        }
        @Override public String toString() {
            return target + " = va_arg " + vaList + ", " + requestedType;
        }
    }

    record VAEnd(TacOperand vaList) implements TacInstruction {
        public VAEnd { Objects.requireNonNull(vaList, "VAEnd.vaList"); }
        @Override public String toString() { return "va_end " + vaList; }
    }

    record VariadicCall(TacOperand target, TacOperand function,
                        List<TacOperand> fixedArgs,
                        List<TacOperand> varArgs) implements TacInstruction {
        public VariadicCall {
            if (target != null) requireVar("VariadicCall.target", target);
            Objects.requireNonNull(function, "VariadicCall.function");
            fixedArgs = List.copyOf(fixedArgs);
            varArgs = List.copyOf(varArgs);
        }
        @Override public String toString() {
            StringBuilder sb = new StringBuilder();
            if (target != null) sb.append(target).append(" = ");
            sb.append("vcall ").append(function).append('(');
            for (int i = 0; i < fixedArgs.size(); i++) {
                if (i > 0) sb.append(", ");
                sb.append(fixedArgs.get(i));
            }
            if (!varArgs.isEmpty()) {
                if (!fixedArgs.isEmpty()) sb.append(", ");
                sb.append("... ");
                for (TacOperand v : varArgs) sb.append(v).append(' ');
                sb.append("...");
            }
            return sb.append(')').toString();
        }
    }

    enum MemoryOrder { RELAXED, CONSUME, ACQUIRE, RELEASE, ACQ_REL, SEQ_CST }

    record Fence(MemoryOrder order) implements TacInstruction {
        public Fence { Objects.requireNonNull(order, "Fence.order"); }
        @Override public String toString() { return "fence " + order; }
    }

    record AtomicLoad(TacOperand.TacVar target, TacOperand address,
                      TacType valueType, MemoryOrder order) implements TacInstruction {
        public AtomicLoad {
            requireVar("AtomicLoad.target", target);
            Objects.requireNonNull(address, "AtomicLoad.address");
            Objects.requireNonNull(order, "AtomicLoad.order");
        }
        @Override public String toString() {
            return target + " = load atomic " + order + " " + valueType + ", " + address;
        }
    }

    record AtomicStore(TacOperand address, TacOperand value,
                       MemoryOrder order) implements TacInstruction {
        public AtomicStore {
            Objects.requireNonNull(address, "AtomicStore.address");
            Objects.requireNonNull(value, "AtomicStore.value");
            Objects.requireNonNull(order, "AtomicStore.order");
        }
        @Override public String toString() {
            return "store atomic " + order + " " + value + ", " + address;
        }
    }

    enum RMWOp { ADD, SUB, AND, OR, XOR, NAND, MIN, MAX, UMIN, UMAX, XCHG }

    record AtomicRMW(TacOperand.TacVar target, RMWOp op,
                     TacOperand address, TacOperand value,
                     MemoryOrder order) implements TacInstruction {
        public AtomicRMW {
            requireVar("AtomicRMW.target", target);
            Objects.requireNonNull(op, "AtomicRMW.op");
            Objects.requireNonNull(address, "AtomicRMW.address");
            Objects.requireNonNull(value, "AtomicRMW.value");
            Objects.requireNonNull(order, "AtomicRMW.order");
        }
        @Override public String toString() {
            return target + " = atomicrmw " + order + " " + op + " " + address + ", " + value;
        }
    }

    record AtomicCmpXchg(TacOperand.TacVar target, TacOperand address,
                         TacOperand expected, TacOperand desired,
                         MemoryOrder successOrder,
                         MemoryOrder failureOrder) implements TacInstruction {
        public AtomicCmpXchg {
            requireVar("AtomicCmpXchg.target", target);
            Objects.requireNonNull(address, "AtomicCmpXchg.address");
            Objects.requireNonNull(expected, "AtomicCmpXchg.expected");
            Objects.requireNonNull(desired, "AtomicCmpXchg.desired");
            Objects.requireNonNull(successOrder, "AtomicCmpXchg.successOrder");
            Objects.requireNonNull(failureOrder, "AtomicCmpXchg.failureOrder");
        }
        @Override public String toString() {
            return target + " = cmpxchg " + successOrder + "/" + failureOrder
                    + " " + address + ", " + expected + ", " + desired;
        }
    }

    record Label(String name) implements TacInstruction {
        public Label { Objects.requireNonNull(name, "Label.name"); }
        @Override public String toString() { return name + ":"; }
    }

    record Goto(String target) implements TacInstruction {
        public Goto { Objects.requireNonNull(target, "Goto.target"); }
        @Override public String toString() { return "goto " + target; }
    }

    record Switch(TacOperand condition, String defaultLabel,
                  List<Case> cases) implements TacInstruction {
        public Switch {
            Objects.requireNonNull(condition, "Switch.condition");
            Objects.requireNonNull(defaultLabel, "Switch.defaultLabel");
            if (cases == null || cases.isEmpty())
                throw new IllegalArgumentException("Switch must have at least one case");
            cases = List.copyOf(cases);
        }
        @Override public String toString() {
            StringBuilder sb = new StringBuilder("switch ").append(condition).append(" { ");
            for (Case c : cases) sb.append(c.value()).append(" -> ").append(c.label()).append("; ");
            sb.append("default -> ").append(defaultLabel).append(" }");
            return sb.toString();
        }
    }

    /**
     * R620: one arm of a {@link Switch}. Marked serializable so a TAC
     * program that contains a switch survives the Java-native
     * serialization used by the on-disk TAC store.
     */
    record Case(long value, String label) implements java.io.Serializable {
        public Case { Objects.requireNonNull(label, "Case.label"); }
    }

    record Branch(TacOperand condition, String trueLabel, String falseLabel) implements TacInstruction {
        public Branch {
            Objects.requireNonNull(condition, "Branch.condition");
            Objects.requireNonNull(trueLabel, "Branch.trueLabel");
            Objects.requireNonNull(falseLabel, "Branch.falseLabel");
        }
        @Override public String toString() {
            return "if " + condition + " goto " + trueLabel + " else goto " + falseLabel;
        }
    }

    record Return(TacOperand value) implements TacInstruction {
        @Override public String toString() {
            return value == null ? "return" : "return " + value;
        }
    }

    record Phi(TacOperand target, List<Incoming> incoming) implements TacInstruction {
        public Phi {
            requireVar("Phi.target", target);
            incoming = List.copyOf(incoming);
            if (incoming.isEmpty())
                throw new IllegalArgumentException("Phi must have at least one incoming edge");
        }
        /**
         * R620: one incoming edge of a {@link Phi}. Marked serializable so
         * a TAC program that contains a phi survives the Java-native
         * serialization used by the on-disk TAC store.
         */
        public record Incoming(String predecessorLabel, TacOperand source)
                implements java.io.Serializable {
            public Incoming {
                Objects.requireNonNull(predecessorLabel, "Incoming.predecessorLabel");
                Objects.requireNonNull(source, "Incoming.source");
            }
        }
        @Override public String toString() {
            StringBuilder sb = new StringBuilder();
            sb.append(target).append(" = phi(");
            for (int i = 0; i < incoming.size(); i++) {
                if (i > 0) sb.append(", ");
                Incoming inc = incoming.get(i);
                sb.append(inc.source()).append('@').append(inc.predecessorLabel());
            }
            return sb.append(')').toString();
        }
    }

    /**
     * R138: a {@link Phi} that lives at the entry of a loop body
     * (the {@code while_body_} / {@code for_body_} / {@code do_body_}
     * block). The {@code headerLabel} field makes the loop-PHI
     * relationship explicit so a downstream analysis can answer
     * "is this Phi the rebind of the induction variable at the
     * top of this loop's body?" in O(1) without re-walking the
     * CFG. The general-purpose {@link Phi} record can carry
     * the same information (the predecessor label identifies
     * the back-edge), but adding a dedicated record keeps the
     * semantic intent visible in the IR and lets the
     * downstream checkers pattern-match on a narrow type.
     *
     * <p>The R132 (2026-07-29) side-table added
     * {@code LoopInfo} for the canonical
     * {@code for (T i = init; i OP bound; i += step)} shape
     * but did not emit IR-level phi nodes. The R118-7
     * incdec-artefact exemption in
     * {@code UnusedValueChecker} was the price: the
     * post-increment's "discarded" use was actually a
     * loop-phi rebind that the analyser didn't recognise
     * as such, so the check was exempted via a
     * TacVar-name heuristic
     * ({@code incdec_post} / {@code incdec}). R138 emits
     * the actual loop phi and adds a structural helper
     * ({@link io.github.maijunsec.fathom.tac.ir.LoopInfo#isLoopBodyEntry})
     * so future R rounds can drop the name heuristic.</p>
     */
    record LoopPhi(TacOperand target, String headerLabel,
                    List<Phi.Incoming> incoming) implements TacInstruction {
        public LoopPhi {
            requireVar("LoopPhi.target", target);
            Objects.requireNonNull(headerLabel, "LoopPhi.headerLabel");
            incoming = List.copyOf(incoming);
            if (incoming.isEmpty())
                throw new IllegalArgumentException(
                        "LoopPhi must have at least one incoming edge");
        }
        @Override public String toString() {
            StringBuilder sb = new StringBuilder();
            sb.append(target).append(" = loop_phi@").append(headerLabel).append('(');
            for (int i = 0; i < incoming.size(); i++) {
                if (i > 0) sb.append(", ");
                Phi.Incoming inc = incoming.get(i);
                sb.append(inc.source()).append('@').append(inc.predecessorLabel());
            }
            return sb.append(')').toString();
        }
    }

    record Nop() implements TacInstruction {
        @Override public String toString() { return "nop"; }
    }

    record Comment(String text) implements TacInstruction {
        public Comment { Objects.requireNonNull(text, "Comment.text"); }
        @Override public String toString() { return "// " + text; }
    }
}