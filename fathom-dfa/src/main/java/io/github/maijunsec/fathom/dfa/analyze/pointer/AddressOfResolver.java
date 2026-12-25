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
package io.github.maijunsec.fathom.dfa.analyze.pointer;

import io.github.maijunsec.fathom.tac.ir.TacAddresses;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * R607: the one place that answers "which variable does this pointer
 * designate?".
 *
 * <p>Before R607 eight sites in {@code fathom-dfa} each re-implemented
 * the same {@code startsWith("&")} + {@code substring(1)} parse of the
 * TAC's string-literal encoding of an address. They disagreed with each
 * other: {@code IntegerOverflowChecker} truncated the name at the
 * <em>first</em> underscore (so {@code &my_data} became {@code "my"}),
 * {@code TaintChecker} stripped a trailing {@code "[0]"} or
 * {@code ".field"}, and {@code ReturnStackAddressChecker} did not look
 * at the name at all.</p>
 *
 * <p>This resolver delegates the leaf recognition to
 * {@link TacAddresses} (which understands both the R607
 * {@code AddressOf} payload and the legacy {@code "&name"} string) and
 * adds the one thing the leaf cannot provide: the <em>producer
 * chain</em>. A pointer argument is usually wrapped — {@code recv(0,
 * (char *)&data, 4)} casts the address — so the resolver follows
 * Cast / BinaryOp / GetElementPtr producers back to the address
 * constant underneath.</p>
 *
 * <p>All lookups are keyed by {@link TacOperand.TacVar#toString()}
 * ({@code name_version}), the canonical SSA identity. Use
 * {@link #producerMap(TacFunction)} to build the map; do not mix key
 * conventions — a lookup with the wrong key shape silently misses and
 * looks like "this pointer designates nothing".</p>
 */
public final class AddressOfResolver {

    /** Guards against a self-referential producer map (cast/cast/cast/...). */
    private static final int MAX_DEPTH = 32;

    private AddressOfResolver() { }

    /**
     * Build the producer map for {@code fn}: every variable produced by
     * a Cast, BinaryOp, GetElementPtr <em>or Assign</em>, keyed by
     * {@link TacOperand.TacVar#toString()}.
     *
     * <p><b>R617:</b> {@code Assign} is now part of the map. It is the
     * way TAC spells "a pointer that points at a named object":
     * {@code dataPtr1_0 = &data}. Without it the producer chain stopped
     * at the pointer variable and no analysis could answer "which
     * object does this pointer designate?".</p>
     *
     * <p>Adding Assign is <em>additive</em>: the two legacy resolvers
     * ({@link #designatedVariable} / {@link #rootVariable}) still do not
     * follow an Assign producer, so a variable whose producer is an
     * Assign resolves to {@code null} exactly as it did before (the
 * lookup used to miss, now it finds an instruction whose type is not
     * one of the followed ones).</p>
     */
    public static Map<String, TacInstruction> producerMap(TacFunction fn) {
        Map<String, TacInstruction> out = new LinkedHashMap<>();
        if (fn == null) return out;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar target = null;
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar av) {
                    target = av;
                } else if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.target() instanceof TacOperand.TacVar bv) {
                    target = bv;
                } else if (ins instanceof TacInstruction.Cast c
                        && c.target() instanceof TacOperand.TacVar cv) {
                    target = cv;
                } else if (ins instanceof TacInstruction.GetElementPtr gep) {
                    // GetElementPtr.target is already a TacVar.
                    target = gep.target();
                }
                if (target != null) out.put(target.toString(), ins);
            }
        }
        return out;
    }

    /**
     * R440: the address leaf an operand carries.
     *
     * <p>The leaf is the {@link TacOperand.AddressOf} payload, so the
     * caller can ask the two questions the payload answers SEPARATELY:
     * which object the address names, and whether it names a place
     * <em>inside</em> that object ({@code &p[0]}, {@code &p->field}) or
     * the object's own storage ({@code &p}).  The two are different
     * questions and the readers that answer them together cannot tell
     * them apart.</p>
     *
     * <p>The producer chain is followed - through an assignment, a
     * cast or a pointer arithmetic - so an address that was copied
     * into a variable resolves to the same leaf as the bare
     * address.</p>
     *
     * <p>The legacy {@code "&name"} string shape is deliberately NOT
     * returned: it cannot say which of the two it is - the legacy
     * reader truncates the path at the first {@code '['} or
     * {@code '.'} - and a reader that cannot tell them apart would
     * answer "a place inside" for an address that names the object's
     * own storage.</p>
     *
     * @param op        the operand
     * @param producers the producer map of the function
     * @return the leaf, or null when the operand carries no address
     */
    public static TacOperand.AddressOf addressLeaf(TacOperand op,
                                                    Map<String, TacInstruction> producers) {
        return addressLeaf(op, producers, 0);
    }

    /** Depth-tracking worker for {@link #addressLeaf}. */
    private static TacOperand.AddressOf addressLeaf(TacOperand op,
                                                     Map<String, TacInstruction> producers,
                                                     int depth) {
        if (op == null || depth > MAX_DEPTH) return null;
        TacOperand.AddressOf leaf = TacAddresses.addressOf(op);
        if (leaf != null) return leaf.designatesNamedObject() ? leaf : null;
        if (!(op instanceof TacOperand.TacVar tv)) return null;
        if (producers == null) return null;
        TacInstruction producer = producers.get(tv.toString());
        if (producer == null) return null;
        if (producer instanceof TacInstruction.Assign a) {
            return addressLeaf(a.source(), producers, depth + 1);
        }
        if (producer instanceof TacInstruction.Cast c) {
            return addressLeaf(c.source(), producers, depth + 1);
        }
        if (producer instanceof TacInstruction.BinaryOp b) {
            TacOperand.AddressOf left = addressLeaf(b.left(), producers, depth + 1);
            if (left != null) return left;
            return addressLeaf(b.right(), producers, depth + 1);
        }
        if (producer instanceof TacInstruction.GetElementPtr g) {
            return addressLeaf(g.base(), producers, depth + 1);
        }
        return null;
    }

    /**
     * The variable whose storage {@code op} designates, or {@code null}
     * when {@code op} is not an address.
     *
     * <p>Follows the producer chain, so a cast or pointer-arithmetic
     * wrapper around an address resolves to the same variable as the
     * bare address.</p>
     */
    public static String designatedVariable(TacOperand op,
                                           Map<String, TacInstruction> producers) {
        return designatedVariable(op, producers, false, 0);
    }

    /** Depth-tracking worker for {@link #designatedVariable}. */
    public static String designatedVariable(TacOperand op,
                                           Map<String, TacInstruction> producers,
                                           int depth) {
        return designatedVariable(op, producers, false, depth);
    }

    /**
     * <b>R617:</b> like {@link #designatedVariable}, but the producer
     * chain may also pass through an {@code Assign}.
     *
     * <p>This is the resolution the address-of cell model needs:
     * {@code p = &x} makes {@code p} designate {@code x}'s storage, so
     * {@code *p} reads and {@code *p = v} writes {@code x}.</p>
     *
     * <p>The legacy resolvers deliberately do NOT follow an Assign:
     * they answer "which object does this pointer value designate",
     * and a plain {@code p = q} copy does not change the answer. Here
     * the question is different — "which object's storage does this
     * address name" — and an Assign of an address IS the answer.</p>
     */
    public static String designatedVariableFollowingAssigns(
            TacOperand op,
            Map<String, TacInstruction> producers) {
        return designatedVariable(op, producers, true, 0);
    }

    /** Depth-tracking worker; {@code followAssigns} selects the R617 mode. */
    private static String designatedVariable(TacOperand op,
                                             Map<String, TacInstruction> producers,
                                             boolean followAssigns,
                                             int depth) {
        if (op == null || depth > MAX_DEPTH) return null;

        // Leaf: the operand is itself an address.
        String leaf = TacAddresses.designatedVariable(op);
        if (leaf != null) return leaf;

        if (!(op instanceof TacOperand.TacVar tv)) return null;
        if (producers == null) return null;
        TacInstruction producer = producers.get(tv.toString());
        if (producer == null) return null;
        if (producer instanceof TacInstruction.Assign a && followAssigns) {
            return designatedVariable(a.source(), producers, followAssigns, depth + 1);
        }
        if (producer instanceof TacInstruction.Cast c) {
            return designatedVariable(c.source(), producers, followAssigns, depth + 1);
        }
        if (producer instanceof TacInstruction.BinaryOp b) {
            String left = designatedVariable(b.left(), producers, followAssigns, depth + 1);
            if (left != null) return left;
            return designatedVariable(b.right(), producers, followAssigns, depth + 1);
        }
        if (producer instanceof TacInstruction.GetElementPtr g) {
            return designatedVariable(g.base(), producers, followAssigns, depth + 1);
        }
        return null;
    }

    /**
     * The <em>root</em> object whose storage {@code op} designates (the
     * array for {@code &arr[3]}, the struct for {@code &obj.f}), or
     * {@code null}.
     */
    public static String rootVariable(TacOperand op,
                                      Map<String, TacInstruction> producers) {
        return rootVariable(op, producers, false, 0);
    }

    /** Depth-tracking worker for {@link #rootVariable}. */
    public static String rootVariable(TacOperand op,
                                      Map<String, TacInstruction> producers,
                                      int depth) {
        return rootVariable(op, producers, false, depth);
    }

    /**
     * <b>R617:</b> like {@link #rootVariable}, but the producer chain
     * may also pass through an {@code Assign}. See
     * {@link #designatedVariableFollowingAssigns} for why the two
     * questions are answered differently.
     */
    public static String rootVariableFollowingAssigns(
            TacOperand op,
            Map<String, TacInstruction> producers) {
        return rootVariable(op, producers, true, 0);
    }

    /** Depth-tracking worker; {@code followAssigns} selects the R617 mode. */
    private static String rootVariable(TacOperand op,
                                      Map<String, TacInstruction> producers,
                                      boolean followAssigns,
                                      int depth) {
        if (op == null || depth > MAX_DEPTH) return null;
        String leaf = TacAddresses.rootVariable(op);
        if (leaf != null) return leaf;
        if (!(op instanceof TacOperand.TacVar tv)) return null;
        if (producers == null) return null;
        TacInstruction producer = producers.get(tv.toString());
        if (producer == null) return null;
        if (producer instanceof TacInstruction.Assign a && followAssigns) {
            return rootVariable(a.source(), producers, followAssigns, depth + 1);
        }
        if (producer instanceof TacInstruction.Cast c) {
            return rootVariable(c.source(), producers, followAssigns, depth + 1);
        }
        if (producer instanceof TacInstruction.BinaryOp b) {
            String left = rootVariable(b.left(), producers, followAssigns, depth + 1);
            if (left != null) return left;
            return rootVariable(b.right(), producers, followAssigns, depth + 1);
        }
        if (producer instanceof TacInstruction.GetElementPtr g) {
            return rootVariable(g.base(), producers, followAssigns, depth + 1);
        }
        return null;
    }
}
