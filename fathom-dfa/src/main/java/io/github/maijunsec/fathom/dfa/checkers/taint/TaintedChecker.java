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
package io.github.maijunsec.fathom.dfa.checkers.taint;

import static io.github.maijunsec.fathom.dfa.analyze.FactKind.Trait.IS_PATH_SINK;
import static io.github.maijunsec.fathom.dfa.analyze.FactKind.Trait.PROPAGATED_BY_DECL;
import static io.github.maijunsec.fathom.dfa.analyze.FactKind.Trait.PROPAGATED_THROUGH_CALL;
import static io.github.maijunsec.fathom.dfa.analyze.FactKind.Trait.UNTRUSTED_SINK;
import static io.github.maijunsec.fathom.dfa.analyze.FactKind.Trait.UNTRUSTED_SOURCE;

import java.util.Set;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;

/**
 * Convenience base class for taint-style checkers. Pre-registers two well-known
 * kinds, {@code UntrustedSource} and {@code UntrustedSink}, exposing them as
 * protected fields.
 *
 * <p>Subclasses override the lifecycle hooks as needed:</p>
 * <pre>
 *   class MyChecker extends TaintedChecker {
 *       {@code @Override} public String id() { return "MyChecker"; }
 *       {@code @Override} public void initState(DfaState s) { ... }
 *   }
 * </pre>
 */
public abstract class TaintedChecker extends DfaChecker {

    /** Marks a value as coming from outside the trust boundary.
     *  ROUND5-ARCH: declared {@code static} so that all per-rule
     *  taint checkers (SqlInjection, LdapInjection, FormatString, ...)
     *  share the same FactKind instance. This sidesteps the
     *  "duplicate fact kind" exception that CheckerRegistry throws
     *  when several TaintedChecker subclasses register a same-named kind
     *  in their own constructors. */
    public static final FactKind untrustedSourceKind =
            FactKind.builder("UntrustedSource")
                    .with(UNTRUSTED_SOURCE)
                    .with(PROPAGATED_BY_DECL)
                    .with(PROPAGATED_THROUGH_CALL)
                    .build();

    /** Marks call sites / use sites that consume sensitive values. */
    public static final FactKind untrustedSinkKind =
            FactKind.builder("UntrustedSink")
                    .with(UNTRUSTED_SINK)
                    .with(IS_PATH_SINK)
                    .build();

    protected TaintedChecker() {
        declareKinds(untrustedSourceKind, untrustedSinkKind);
    }

    @Override
    public Set<FactKind> readKinds() {
        return Set.of(untrustedSourceKind, untrustedSinkKind);
    }
}
