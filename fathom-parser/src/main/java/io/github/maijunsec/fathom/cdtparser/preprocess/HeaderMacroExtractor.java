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
package io.github.maijunsec.fathom.cdtparser.preprocess;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * R28: Recursively scans header file directories to extract #define
 * directives and inject them into ScannerInfo.
 *
 * <p>Motivation: real projects have many #define scattered across headers
 * (config.h, platform.h, common_defs.h, etc.), so relying only on macros
 * seen in user source files is insufficient. We pre-scan the include path
 * and feed all #define to CDT ahead of time.
 *
 * <p>Design:
 * <ul>
 *   <li>Recursively scans files / directories with controllable depth
 *       (default 5)</li>
 *   <li>Only accepts .h / .hpp / .hxx / .hh / .inc suffixes</li>
 *   <li>Per-file size cap (default 256 KB) to avoid misreading large files</li>
 *   <li>Extracted macros are merged into the returned map in
 *       "later-defined-wins" order</li>
 *   <li>Minimal recognition for #if/#ifdef blocks: undefined identifiers
 *       are treated as 0 to avoid conditional-macro dead code</li>
 * </ul>
 *
 * <p>Note: this is not a full preprocessor; it only expands one level of
 * complex #include chains. When it encounters #ifdef CONFIG_FOO, it
 * assumes CONFIG_FOO is always 1 (the most permissive policy, exposing
 * all branches to CDT). In real projects, callers can set CONFIG_FOO to 0
 * in baseMacros to suppress branches the other way.
 */
public final class HeaderMacroExtractor {

    /** Per-file size cap (bytes). */
    public static final long DEFAULT_MAX_FILE_SIZE = 256 * 1024L;
    /** Recursion depth cap. */
    public static final int DEFAULT_MAX_DEPTH = 5;
    /** Accepted file suffixes. */
    public static final String[] HEADER_SUFFIXES = {".h", ".hpp", ".hxx", ".hh", ".inc"};

    private final long maxFileSize;
    private final int maxDepth;
    private final MacroExpander expander = new MacroExpander();

    public HeaderMacroExtractor() {
        this(DEFAULT_MAX_FILE_SIZE, DEFAULT_MAX_DEPTH);
    }

    public HeaderMacroExtractor(long maxFileSize, int maxDepth) {
        this.maxFileSize = maxFileSize;
        this.maxDepth = maxDepth;
    }

    /**
     * Scans a single file and extracts #define.
     *
     * @return an empty map when the file cannot be read
     */
    public Map<String, String> extractFromFile(Path file) {
        Map<String, String> out = new LinkedHashMap<>();
        if (file == null || !Files.isRegularFile(file)) return out;
        long size;
        try { size = Files.size(file); }
        catch (IOException e) { return out; }
        if (size > maxFileSize) return out;
        String content;
        try { content = Files.readString(file, StandardCharsets.UTF_8); }
        catch (IOException e) { return out; }
        return expander.toScannerInfo(content, out, true);
    }

    /**
     * Recursively scans a directory.
     *
     * @param root directory root
     * @return extracted macros (in file traversal order)
     */
    public Map<String, String> extractFromDirectory(Path root) {
        Map<String, String> out = new LinkedHashMap<>();
        if (root == null || !Files.isDirectory(root)) return out;
        try (var stream = Files.walk(root, maxDepth)) {
            stream.filter(Files::isRegularFile)
                    .filter(p -> hasHeaderSuffix(p.getFileName().toString()))
                    .sorted()
                    .forEach(p -> {
                        Map<String, String> one = extractFromFile(p);
                        out.putAll(one);
                    });
        } catch (IOException e) {
            // silent: if the directory is unreadable, return what we have
        }
        return out;
    }

    /**
     * Convenience method: merges the directory scan result into the base map.
     */
    public Map<String, String> mergeInto(
            Path root,
            Map<String, String> baseMacros,
            boolean overwrite) {
        Map<String, String> out = new LinkedHashMap<>(baseMacros);
        Map<String, String> extracted = extractFromDirectory(root);
        if (overwrite) {
            out.putAll(extracted);
        } else {
            for (var e : extracted.entrySet()) {
                out.putIfAbsent(e.getKey(), e.getValue());
            }
        }
        return out;
    }

    private static boolean hasHeaderSuffix(String name) {
        String lower = name.toLowerCase();
        for (String suf : HEADER_SUFFIXES) {
            if (lower.endsWith(suf)) return true;
        }
        return false;
    }
}
