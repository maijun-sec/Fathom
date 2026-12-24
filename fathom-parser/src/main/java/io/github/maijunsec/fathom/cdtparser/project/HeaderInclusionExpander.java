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
package io.github.maijunsec.fathom.cdtparser.project;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * R87C: textual 1-level include expander. Replaces top-level
 * {@code #include "X.h"} / {@code #include <X.h>} lines in a source
 * string with the file content of the matching header, so CDT
 * sees a single self-contained translation unit.
 *
 * <h3>Motivation</h3>
 *
 * <p>CDT's public {@code IncludeFileContentProvider} API does not
 * support a standalone (no-OSGi) environment:</p>
 *
 * <ul>
 *   <li>{@code getEmptyFilesProvider()} returns null for every
 *       include — every {@code #include} is unresolved.</li>
 *   <li>{@code getSavedFilesProvider()} throws
 *       {@code IllegalStateException: Workspace is already closed}
 *       in any environment that does not have the
 *       {@code org.eclipse.core.resources} bundle running.</li>
 *   <li>{@code adapt(ICodeReaderFactory)} requires
 *       {@code AbstractCodeReaderFactory} (an internal class) so
 *       user-implemented factories are rejected with
 *       {@code IllegalArgumentException: Invalid code reader factory}.</li>
 * </ul>
 *
 * <p>R86 sidestepped this by force-including a hand-rolled
 * {@code SystemHeadersModel} that covers every standard symbol
 * the engine needs. R87C layers a textual include expander on top
 * so user project headers ({@code #include "myheader.h"}) are
 * actually resolved and parsed instead of remaining as
 * {@code Unresolved inclusion} diagnostics.</p>
 *
 * <h3>Scope</h3>
 *
 * <ul>
 *   <li>1-level only (no recursion). A header's own
 *       {@code #include} directives are passed through to CDT as
 *       unresolved; the {@code SystemHeadersModel} force-include
 *       covers the symbols those headers need.</li>
 *   <li>Top-level only: a {@code #include} inside a
 *       {@code #if}/{@code #ifdef}/etc. block is left alone (we
 *       don't evaluate preprocessor conditions).</li>
 *   <li>Resolves quoted ({@code "X.h"}) and angle ({@code <X.h>})
 *       forms. Quoted forms also search the project root
 *       directory; angle forms only search the include path.</li>
 * </ul>
 */
public final class HeaderInclusionExpander {

    private final List<String> includePaths;
    private final String stdlibFallbackContent;

    public HeaderInclusionExpander(List<String> includePaths,
                                    String stdlibFallbackContent) {
        this.includePaths = includePaths;
        this.stdlibFallbackContent = stdlibFallbackContent;
    }

    /**
     * R87C: expand top-level {@code #include} lines in {@code source}.
     * The lookup order is:
     * <ol>
     *   <li>the project root (relative to {@code projectRoot}, if
     *       non-null) — for {@code #include "X.h"} only;</li>
     *   <li>each entry in {@link #includePaths} in order;</li>
     *   <li>the bundled {@link SystemHeadersModel} (if the name
     *       looks like a standard header) — replaced with the
     *       single guard-prefixed model so every standard symbol
     *       remains visible.</li>
     * </ol>
     * If none of these resolve, the {@code #include} line is left
     * intact (CDT will report an unresolved-inclusion diagnostic,
     * which is benign when {@code useModeledSystemHeaders()} is
     * on).
     *
     * <p>A {@code #line} pragma is inserted after each replacement
     * to keep the line numbering of the original source visible
     * to diagnostics.</p>
     */
    public String expand(String source, Path projectRoot) {
        if (source == null || source.isEmpty()) return source;
        String[] lines = source.split("\\R", -1);
        StringBuilder out = new StringBuilder(source.length() + 4096);
        boolean inConditional = false;
        int conditionalDepth = 0;
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            String trimmed = line.trim();
            // Track #if/#endif nesting so we don't expand includes
            // inside conditionals.
            if (trimmed.startsWith("#if")
                    || trimmed.startsWith("#ifdef")
                    || trimmed.startsWith("#ifndef")) {
                inConditional = true;
                conditionalDepth++;
            } else if (trimmed.startsWith("#endif")) {
                conditionalDepth = Math.max(0, conditionalDepth - 1);
                if (conditionalDepth == 0) inConditional = false;
            } else if (trimmed.startsWith("#include")
                    && !inConditional) {
                IncludeRef ref = parseInclude(trimmed);
                if (ref != null) {
                    String resolved = resolve(ref, projectRoot);
                    if (resolved != null) {
                        out.append("#line ")
                           .append(i + 1)
                           .append(' ')
                           .append('"')
                           .append(ref.name)
                           .append("\"\n");
                        out.append(resolved);
                        if (!resolved.endsWith("\n")) out.append('\n');
                        out.append("#line ")
                           .append(i + 2)
                           .append(' ')
                           .append('"')
                           .append("__expanded__")
                           .append("\"\n");
                        continue;
                    }
                }
            }
            out.append(line);
            if (i < lines.length - 1) out.append('\n');
        }
        return out.toString();
    }

    /** Parsed {@code #include "X"} / {@code #include <X>} reference. */
    private record IncludeRef(String name, boolean angle) {}

    private static IncludeRef parseInclude(String line) {
        // Strip leading '#' and 'include' keyword.
        int idx = "#include".length();
        while (idx < line.length() && Character.isWhitespace(line.charAt(idx))) {
            idx++;
        }
        if (idx >= line.length()) return null;
        char open = line.charAt(idx);
        char close = (open == '"') ? '"' : (open == '<') ? '>' : '\0';
        if (close == '\0') return null;
        int end = line.indexOf(close, idx + 1);
        if (end < 0) return null;
        return new IncludeRef(line.substring(idx + 1, end), open == '<');
    }

    private String resolve(IncludeRef ref, Path projectRoot) {
        // 1. Project root for quoted includes.
        if (!ref.angle && projectRoot != null) {
            Path p = projectRoot.resolve(ref.name);
            if (Files.isRegularFile(p)) return read(p);
        }
        // 2. Include path.
        for (String ip : includePaths) {
            if (ip == null || ip.isEmpty()) continue;
            Path base = Path.of(ip);
            Path p = base.resolve(ref.name);
            if (Files.isRegularFile(p)) return read(p);
        }
        // 3. System headers fallback (single guard-prefixed model).
        if (ref.angle && stdlibFallbackContent != null) {
            return stdlibFallbackContent;
        }
        return null;
    }

    private static String read(Path p) {
        try {
            return Files.readString(p);
        } catch (IOException e) {
            return null;
        }
    }
}
