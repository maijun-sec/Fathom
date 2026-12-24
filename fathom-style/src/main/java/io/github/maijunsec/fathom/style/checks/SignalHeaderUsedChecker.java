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

import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIncludeStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "signal-header-used".
 *
 * <p>Detects: the use of the standard signal facility - the {@code signal}
 * function of {@code <signal.h>} or its C++ spelling {@code <csignal>}.</p>
 *
 * <p>Covered by MISRA C++:2023 rule 21.10.3 (Required): a signal handler
 * interrupts an arbitrary point of the program, so the code it runs cannot
 * rely on the state of the program.</p>
 *
 * <p>The finding sits on the call that installs the handler, not on the
 * include that brings the facility in: the include says the facility is
 * available, the call is the place the program takes it. A file that
 * includes the header and never calls it is reported on the include,
 * because then the include is the only thing there is to report.</p>
 *
 * <p>The call is the one the parser built. A parser that reads
 * {@code signal(sig, handler)} as a declaration - which is what it does
 * when {@code sig} is not a name it knows - leaves the use without a call
 * around it, and then the include is what the file is reported on.</p>
 */
public final class SignalHeaderUsedChecker extends AbstractStyleCheck {

    /** The signal include the rule is about, {@code null} when there is none. */
    private IASTPreprocessorIncludeStatement signalInclude;

    /** Whether the rule has reported already. */
    private boolean reported;

    public SignalHeaderUsedChecker() {
        super("signal-header-used", "standard signal facility used",
              REQUIRED, IASTFunctionCallExpression.class,
              IASTPreprocessorIncludeStatement.class);
    }

    @Override
    public void init(StyleContext ctx) {
        signalInclude = null;
        reported = false;
        for (java.util.Map.Entry<String, IASTPreprocessorIncludeStatement> entry
                : LibraryRuleSupport.includedHeaders(ctx.unit()).entrySet()) {
            if (LibraryRuleSupport.SIGNAL_HEADERS.contains(entry.getKey())) {
                signalInclude = entry.getValue();
                return;
            }
        }
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (signalInclude == null || reported) return;
        if (node instanceof IASTFunctionCallExpression call) {
            if (!LibraryRuleSupport.calls(call, "signal")) return;
            reported = true;
            flag(ctx, call, "standard signal facility used: a signal handler "
                    + "interrupts the program at an arbitrary point");
            return;
        }
        if (node instanceof IASTPreprocessorIncludeStatement inc) {
            if (inc != signalInclude) return;
            reported = true;
            flag(ctx, inc, "standard signal header included: a signal handler "
                    + "interrupts the program at an arbitrary point");
        }
    }
}
