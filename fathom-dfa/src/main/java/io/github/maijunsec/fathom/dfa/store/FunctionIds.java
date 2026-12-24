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
package io.github.maijunsec.fathom.dfa.store;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R407: the identity of a definition inside a translation unit.
 *
 * <p>This is the ONE reader of "which function is this definition?".
 * Both stores ask it, so the id a definition gets in RAM and the id it
 * gets on disk are the same answer.</p>
 *
 * <p>A file does not name a definition by itself: two classes in one
 * file may define a method of the SAME name, and those are two
 * different functions.  With one id for both, the second registration
 * replaced the first - the store held one of the two, and the defect
 * inside the other one was never reported.</p>
 *
 * <p>The rule is therefore the smallest identity that tells the
 * definitions of a file apart:</p>
 *
 * <ul>
 *   <li>the leaf name alone, when the file holds ONE definition with
 *       that name - which is the ordinary case, and keeps the id of
 *       every such definition exactly as it was;</li>
 *   <li>the leaf name plus the class the definition belongs to, when
 *       the file holds more than one - the class is read from the
 *       class-qualified name, so both shapes of a method are covered:
 *       a method defined inside its class body and a method defined
 *       out of line.</li>
 * </ul>
 */
public final class FunctionIds {

    private FunctionIds() { }

    /**
     * The leaf names that more than one definition of the program shares.
     *
     * @param program the translation unit
     * @return the ambiguous leaf names
     */
    public static Set<String> ambiguousLeafNames(TacProgram program) {
        Map<String, Integer> counts = new HashMap<>();
        for (TacFunction fn : program.functions()) {
            counts.merge(fn.name(), 1, Integer::sum);
        }
        Set<String> out = new HashSet<>();
        for (Map.Entry<String, Integer> e : counts.entrySet()) {
            if (e.getValue() > 1) out.add(e.getKey());
        }
        return out;
    }

    /**
     * The class (or the namespace) a definition belongs to.
     *
     * <p>The class-qualified name is the one reader of that fact
     * (R405): a method defined inside its class body carries the class
     * in the enclosing-class field, a method defined out of line
     * carries it in the qualified name, and both spell the same
     * {@code Class::method}.</p>
     *
     * @param fn the definition
     * @return the qualifier, or the empty string when the definition
     *         belongs to no class
     */
    public static String qualifierOf(TacFunction fn) {
        String qualified = fn.classQualifiedName();
        if (qualified == null) return "";
        int sep = qualified.lastIndexOf("::");
        return sep <= 0 ? "" : qualified.substring(0, sep);
    }

    /**
     * The identity of one definition.
     *
     * @param sourceFile        the translation unit the definition is in
     * @param fn                the definition
     * @param ambiguousLeafNames the leaf names the translation unit
     *                           holds more than one definition of
     * @return the identity of the definition
     */
    public static GlobalFunctionId of(String sourceFile, TacFunction fn,
                                      Set<String> ambiguousLeafNames) {
        String qualifier = ambiguousLeafNames.contains(fn.name())
                ? qualifierOf(fn) : "";
        return GlobalFunctionId.ofFileFunction(sourceFile, fn.name(), qualifier);
    }
}
