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

import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIncludeStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "c-library-mixed".
 *
 * <p>Detects: a translation unit that includes both a C library header
 * ({@code <stdio.h>}, {@code <stdlib.h>}, {@code <string.h>}, {@code <math.h>},
 * {@code <time.h>}) and a C++ library header ({@code <iostream>},
 * {@code <vector>}, {@code <string>}, {@code <algorithm>}, {@code <memory>},
 * {@code <map>}, {@code <set>}).</p>
 *
 * <p>The finding is reported on the first C++ library header of the file:
 * that is the include that pulls the C++ library into a translation unit that
 * already uses the C library.</p>
 */
public final class CLibraryMixedChecker extends AbstractStyleCheck {

    public CLibraryMixedChecker() {
        super("c-library-mixed", "C library and C++ library used in the same file",
              ADVISORY, IASTPreprocessorIncludeStatement.class);
    }

    /** The C++ library include that completes the mix, {@code null} when there is none. */
    private IASTPreprocessorIncludeStatement mixedInclude;

    @Override
    public void init(StyleContext ctx) {
        mixedInclude = null;
        Map<String, IASTPreprocessorIncludeStatement> headers =
                LibraryRuleSupport.includedHeaders(ctx.unit());
        boolean hasC = false;
        for (String name : headers.keySet()) {
            if (LibraryRuleSupport.C_LIBRARY_HEADERS.contains(name)) {
                hasC = true;
                break;
            }
        }
        if (!hasC) return;
        for (Map.Entry<String, IASTPreprocessorIncludeStatement> entry : headers.entrySet()) {
            if (LibraryRuleSupport.CPP_LIBRARY_HEADERS.contains(entry.getKey())) {
                mixedInclude = entry.getValue();
                return;
            }
        }
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorIncludeStatement inc)) return;
        if (inc != mixedInclude) return;
        flag(ctx, inc, "C++ library header mixed with a C library header "
                + "in the same translation unit");
    }
}
