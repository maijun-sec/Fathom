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

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;

/**
 * Immutable configuration for {@link CdtProjectParser}. Built with
 * {@link Builder}; sensible defaults are obtained via
 * {@link #defaults()}.
 *
 * <p>Field semantics:</p>
 * <ul>
 *   <li>{@link #languageStandard()} &mdash; the language standard passed
 *       to CDT (drives {@code __cplusplus}). One of
 *       {@code "c++11"}, {@code "c++14"}, {@code "c++17"},
 *       {@code "c++20"}, {@code "c++23"}, {@code "c11"}, {@code "c17"},
 *       etc. {@code null} means "auto-detect from file extension".</li>
 *   <li>{@link #skipDirectories()} &mdash; directory names (matched
 *       case-insensitively) that should not be recursed into.</li>
 *   <li>{@link #sourceExtensions()} / {@link #headerExtensions()} &mdash;
 *       filename suffixes used by {@link FolderScanner} to classify
 *       files. Lowercase, with leading dot.</li>
 *   <li>{@link #useModeledSystemHeaders()} &mdash; when {@code true} the
 *       generated header file from {@link SystemHeadersModel} is
 *       forced-included into every TU.</li>
 *   <li>{@link #extraDefines()} &mdash; additional pre-defined symbols
 *       layered on top of the BuiltinMacros defaults.</li>
 *   <li>{@link #extraIncludePaths()} &mdash; additional -I paths
 *       layered on top of those auto-discovered by
 *       {@link HeaderSearchBuilder}.</li>
 *   <li>{@link #maxDepth()} &mdash; if non-null, directory recursion
 *       stops beyond this depth (relative to root).</li>
 *   <li>{@link #parallel()} &mdash; if {@code true} TUs are parsed in
 *       parallel using a {@code ForkJoinPool} sized to
 *       {@code Runtime.availableProcessors()}.</li>
 *   <li>{@link #progressSink()} &mdash; optional callback invoked once
 *       per parsed TU. Used by the CLI to print progress lines.</li>
 * </ul>
 */
public final class ParseOptions {

    private final String languageStandard;
    private final Set<String> skipDirectories;
    private final Set<String> sourceExtensions;
    private final Set<String> headerExtensions;
    private final boolean useModeledSystemHeaders;
    private final boolean useBuildConfig;
    private final Map<String, String> extraDefines;
    private final List<String> extraIncludePaths;
    private final Integer maxDepth;
    private final boolean parallel;
    private final ProgressSink progressSink;
    /** R87C: when {@code true}, top-level {@code #include} lines are
     *  resolved textually (project root + includePaths + system
     *  header fallback) and inlined into the source before CDT
     *  parses it. Default {@code false} — the R86 default flow
     *  uses force-included {@code SystemHeadersModel} only. */
    private final boolean useTextualIncludeExpansion;

    private ParseOptions(Builder b) {
        this.languageStandard = b.languageStandard;
        this.skipDirectories = unmodifiableCopy(b.skipDirectories);
        this.sourceExtensions = unmodifiableCopy(b.sourceExtensions);
        this.headerExtensions = unmodifiableCopy(b.headerExtensions);
        this.useModeledSystemHeaders = b.useModeledSystemHeaders;
        this.useBuildConfig = b.useBuildConfig;
        this.extraDefines = Map.copyOf(b.extraDefines);
        this.extraIncludePaths = List.copyOf(b.extraIncludePaths);
        this.maxDepth = b.maxDepth;
        this.parallel = b.parallel;
        this.progressSink = b.progressSink;
        this.useTextualIncludeExpansion = b.useTextualIncludeExpansion;
    }

    public String languageStandard()         { return languageStandard; }
    public Set<String> skipDirectories()     { return skipDirectories; }
    public Set<String> sourceExtensions()    { return sourceExtensions; }
    public Set<String> headerExtensions()    { return headerExtensions; }
    public boolean useModeledSystemHeaders() { return useModeledSystemHeaders; }
    public boolean useBuildConfig()          { return useBuildConfig; }
    public Map<String, String> extraDefines(){ return extraDefines; }
    public List<String> extraIncludePaths()  { return extraIncludePaths; }
    public Integer maxDepth()                { return maxDepth; }
    public boolean parallel()                { return parallel; }
    public ProgressSink progressSink()       { return progressSink; }
    public boolean useTextualIncludeExpansion() { return useTextualIncludeExpansion; }

    /** Returns a fresh builder pre-filled with the documented defaults. */
    public static ParseOptions defaults() { return new Builder().build(); }

    public Builder toBuilder() {
        return new Builder()
            .languageStandard(languageStandard)
            .skipDirectories(skipDirectories)
            .sourceExtensions(sourceExtensions)
            .headerExtensions(headerExtensions)
            .useModeledSystemHeaders(useModeledSystemHeaders)
            .useTextualIncludeExpansion(useTextualIncludeExpansion)
            .useBuildConfig(useBuildConfig)
            .extraDefines(extraDefines)
            .extraIncludePaths(extraIncludePaths)
            .maxDepth(maxDepth)
            .parallel(parallel)
            .progressSink(progressSink);
    }

    private static Set<String> unmodifiableCopy(Set<String> in) {
        return Set.copyOf(in);
    }

    // ------------------------------------------------------------------
    // ProgressSink —pluggable hook for the CLI to print progress.
    // ------------------------------------------------------------------

    /**
     * Callback invoked by {@link CdtProjectParser} once per parsed TU.
     * Implementations should be thread-safe; the sink is called from
     * worker threads when {@link #parallel()} is {@code true}.
     */
    @FunctionalInterface
    public interface ProgressSink {
        void onProgress(int parsed, int total, String sourceFile);
    }

    /** No-op sink used when none is supplied. */
    public static final ProgressSink NOOP_SINK = (p, t, s) -> {};

    // ------------------------------------------------------------------
    // Builder
    // ------------------------------------------------------------------

    public static final class Builder {
        private String languageStandard = null;
        private Set<String> skipDirectories = new LinkedHashSet<>(FolderScanner.DEFAULT_SKIP_DIRS);
        private Set<String> sourceExtensions = new LinkedHashSet<>(FolderScanner.SOURCE_EXTS);
        private Set<String> headerExtensions = new LinkedHashSet<>(FolderScanner.HEADER_EXTS);
        private boolean useModeledSystemHeaders = true;
        private boolean useBuildConfig = true;
        private Map<String, String> extraDefines = new TreeMap<>();
        private List<String> extraIncludePaths = new java.util.ArrayList<>();
        private Integer maxDepth = null;
        private boolean parallel = false;
        private ProgressSink progressSink = NOOP_SINK;
        private boolean useTextualIncludeExpansion = false;

        public Builder languageStandard(String s)           { this.languageStandard = s; return this; }
        public Builder skipDirectories(Set<String> s)      { this.skipDirectories = new LinkedHashSet<>(s); return this; }
        public Builder sourceExtensions(Set<String> s)     { this.sourceExtensions = new LinkedHashSet<>(s); return this; }
        public Builder headerExtensions(Set<String> s)     { this.headerExtensions = new LinkedHashSet<>(s); return this; }
        public Builder useModeledSystemHeaders(boolean v)  { this.useModeledSystemHeaders = v; return this; }
        public Builder useBuildConfig(boolean v)           { this.useBuildConfig = v; return this; }
        public Builder extraDefines(Map<String, String> m) { this.extraDefines = new TreeMap<>(m); return this; }
        public Builder extraIncludePaths(List<String> l)   { this.extraIncludePaths = new ArrayList<>(l); return this; }
        public Builder maxDepth(Integer d)                 { this.maxDepth = d; return this; }
        public Builder parallel(boolean v)                 { this.parallel = v; return this; }
        public Builder progressSink(ProgressSink s)        { this.progressSink = Objects.requireNonNullElse(s, NOOP_SINK); return this; }
        public Builder useTextualIncludeExpansion(boolean v) { this.useTextualIncludeExpansion = v; return this; }

        /** Convenience: extra define as a single key=value pair. */
        public Builder define(String name, String value) {
            this.extraDefines.put(name, value == null ? "1" : value);
            return this;
        }

        /** Convenience: add a comma-separated list of skip directories. */
        public Builder skip(String csv) {
            if (csv == null || csv.isBlank()) return this;
            for (String s : csv.split(",")) {
                String t = s.trim();
                if (!t.isEmpty()) this.skipDirectories.add(t);
            }
            return this;
        }

        public ParseOptions build() {
            return new ParseOptions(this);
        }
    }
}