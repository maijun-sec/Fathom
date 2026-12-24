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
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTElaboratedTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTNamedTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIncludeStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "cstdio-mixed".
 *
 * <p>Detects: a translation unit that brings in the C input/output interface
 * - the header {@code <stdio.h>} or {@code <cstdio>} - and uses the C++
 * stream interface as well: a stream header, one of the standard stream
 * objects or a standard stream type.</p>
 *
 * <p>Covered by MISRA C++:2023 rule 30.0.1 (Required): the C input/output
 * functions shall not be used. The two interfaces reach the same devices
 * through different paths, and a program that holds both has two sets of
 * buffering and two sets of error reporting. This rule reports the
 * translation unit that holds both interfaces; the calls themselves belong
 * to the rule that reports the C input/output routines.</p>
 *
 * <p>The predicate is the pair of interfaces in one translation unit: the C
 * header has to be there and the C++ streams have to be used.</p>
 *
 * <p>The finding is reported on the include directive that brings the C
 * interface in.</p>
 */
public final class CStdioMixedChecker extends AbstractStyleCheck {

    /** The headers that bring in the C input/output interface. */
    private static final Set<String> C_IO_HEADERS = Set.of("stdio.h", "cstdio");

    /** The headers that bring in the C++ stream interface. */
    private static final Set<String> CPP_STREAM_HEADERS = Set.of(
            "iostream", "fstream", "sstream", "iomanip", "ios", "istream",
            "ostream", "streambuf", "iosfwd");

    /** The standard C++ stream objects. */
    private static final Set<String> CPP_STREAM_OBJECTS = Set.of(
            "std::cin", "std::cout", "std::cerr", "std::clog",
            "std::wcin", "std::wcout", "std::wcerr", "std::wclog");

    /** The standard C++ stream types. */
    private static final Set<String> CPP_STREAM_TYPES = Set.of(
            "std::istream", "std::ostream", "std::iostream",
            "std::ifstream", "std::ofstream", "std::fstream",
            "std::stringstream", "std::istringstream", "std::ostringstream");

    /** The include that brings the C interface in, {@code null} when there is none. */
    private IASTPreprocessorIncludeStatement cIoInclude;

    public CStdioMixedChecker() {
        super("cstdio-mixed", "C input/output mixed with C++ streams in the same file",
              REQUIRED, IASTPreprocessorIncludeStatement.class);
    }

    @Override
    public void init(StyleContext ctx) {
        cIoInclude = null;
        Map<String, IASTPreprocessorIncludeStatement> headers =
                LibraryRuleSupport.includedHeaders(ctx.unit());
        for (Map.Entry<String, IASTPreprocessorIncludeStatement> entry
                : headers.entrySet()) {
            if (!C_IO_HEADERS.contains(entry.getKey())) continue;
            cIoInclude = entry.getValue();
            break;
        }
        if (cIoInclude == null) return;
        if (!usesCppStreams(ctx, headers)) cIoInclude = null;
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorIncludeStatement inc)) return;
        if (inc != cIoInclude) return;
        flag(ctx, inc, "the C input/output interface and the C++ streams in "
                + "the same translation unit: the two buffer and report "
                + "errors differently");
    }

    /** True when the translation unit uses the C++ stream interface. */
    private static boolean usesCppStreams(
            StyleContext ctx,
            Map<String, IASTPreprocessorIncludeStatement> headers) {
        for (String header : headers.keySet()) {
            if (CPP_STREAM_HEADERS.contains(header)) return true;
        }
        for (IASTIdExpression id
                : LibraryRuleSupport.collect(ctx.unit(), IASTIdExpression.class)) {
            if (CPP_STREAM_OBJECTS.contains(LibraryRuleSupport.rawName(id.getName()))) {
                return true;
            }
        }
        for (IASTNamedTypeSpecifier type
                : LibraryRuleSupport.collect(ctx.unit(), IASTNamedTypeSpecifier.class)) {
            if (CPP_STREAM_TYPES.contains(LibraryRuleSupport.declSpecName(type))) {
                return true;
            }
        }
        for (IASTElaboratedTypeSpecifier type
                : LibraryRuleSupport.collect(ctx.unit(), IASTElaboratedTypeSpecifier.class)) {
            if (CPP_STREAM_TYPES.contains(LibraryRuleSupport.declSpecName(type))) {
                return true;
            }
        }
        return false;
    }
}
