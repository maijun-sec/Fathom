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

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Aggregated build-system configuration extracted from CMakeLists.txt,
 * {@code *.cmake} modules, and (optionally) {@code Makefile}s found
 * under a project root.
 *
 * <p>Held by {@link CdtProjectParser} and merged into the per-TU
 * {@code IScannerInfo} alongside the modeled-system-headers and the
 * header-search-path auto-discovery of {@link HeaderSearchBuilder}.</p>
 *
 * <p>The class is intentionally a simple, immutable POJO so callers can
 * inspect or amend it after extraction but before it is fed into the
 * parser.</p>
 */
public final class BuildConfig {

    /** Where each piece came from &mdash; useful for debug output. */
    public enum Source {
        CMAKE, MAKEFILE
    }

    /** Single entry contributed by one CMake command / Makefile variable. */
    public static final class Entry {
        public final Source source;
        public final Path originFile;        // file we parsed; may be null
        public final int originLine;          // 1-based; 0 if unknown
        public final String rawText;          // original CMake/Make text

        public Entry(Source source, Path originFile, int originLine, String rawText) {
            this.source = source;
            this.originFile = originFile;
            this.originLine = originLine;
            this.rawText = rawText;
        }
    }

    /** A list of include paths grouped by whether they were marked SYSTEM. */
    public static final class IncludeGroup {
        public final boolean system;
        public final List<String> paths;
        public final List<Entry> origins;

        public IncludeGroup(boolean system) {
            this.system = system;
            this.paths = new ArrayList<>();
            this.origins = new ArrayList<>();
        }
    }

    private final List<IncludeGroup> includeGroups;
    private final Map<String, String> defines;
    private final List<Entry> defineOrigins;
    private final String languageStandard;       // e.g. "c++17"
    private final Entry languageStandardOrigin;
    private final List<String> compileOptions;   // raw -W... -f... flags (advisory only)
    private final List<Entry> compileOptionOrigins;

    private BuildConfig(Builder b) {
        this.includeGroups = List.copyOf(b.includeGroups);
        this.defines = Collections.unmodifiableMap(new LinkedHashMap<>(b.defines));
        this.defineOrigins = List.copyOf(b.defineOrigins);
        this.languageStandard = b.languageStandard;
        this.languageStandardOrigin = b.languageStandardOrigin;
        this.compileOptions = List.copyOf(b.compileOptions);
        this.compileOptionOrigins = List.copyOf(b.compileOptionOrigins);
    }

    public List<IncludeGroup> includeGroups() { return includeGroups; }
    public Map<String, String> defines()       { return defines; }
    public List<Entry> defineOrigins()         { return defineOrigins; }
    public String languageStandard()          { return languageStandard; }
    public Entry languageStandardOrigin()     { return languageStandardOrigin; }
    public List<String> compileOptions()      { return compileOptions; }
    public List<Entry> compileOptionOrigins() { return compileOptionOrigins; }

    /** Flatten all include paths into a single ordered list (system + user interleaved by declaration order). */
    public List<String> flatIncludePaths() {
        List<String> out = new ArrayList<>();
        for (IncludeGroup g : includeGroups) out.addAll(g.paths);
        return out;
    }

    /** Pretty-print a one-screen summary, useful in CLI output. */
    public String summary() {
        StringBuilder sb = new StringBuilder();
        sb.append("BuildConfig{");
        sb.append(" includes=").append(flatIncludePaths().size());
        sb.append(" (");
        for (IncludeGroup g : includeGroups) {
            sb.append(g.system ? "[sys]" : "[usr]");
            sb.append(g.paths.size()).append(" ");
        }
        sb.append(")");
        sb.append(", defines=").append(defines.size());
        if (languageStandard != null) sb.append(", std=").append(languageStandard);
        sb.append(", compile-options=").append(compileOptions.size());
        sb.append(" }");
        return sb.toString();
    }

    public static Builder builder() { return new Builder(); }

    public static final class Builder {
        private final List<IncludeGroup> includeGroups = new ArrayList<>();
        private final Map<String, String> defines = new LinkedHashMap<>();
        private final List<Entry> defineOrigins = new ArrayList<>();
        private String languageStandard;
        private Entry languageStandardOrigin;
        private final List<String> compileOptions = new ArrayList<>();
        private final List<Entry> compileOptionOrigins = new ArrayList<>();

        public Builder addInclude(String path, boolean system, Entry origin) {
            IncludeGroup grp = includeGroups.isEmpty()
                ? null
                : includeGroups.get(includeGroups.size() - 1);
            if (grp == null || grp.system != system) {
                grp = new IncludeGroup(system);
                includeGroups.add(grp);
            }
            grp.paths.add(path);
            if (origin != null) grp.origins.add(origin);
            return this;
        }

        public Builder addDefine(String name, String value, Entry origin) {
            defines.put(name, value == null ? "1" : value);
            if (origin != null) defineOrigins.add(origin);
            return this;
        }

        public Builder setLanguageStandard(String std, Entry origin) {
            this.languageStandard = std;
            this.languageStandardOrigin = origin;
            return this;
        }

        public Builder addCompileOption(String opt, Entry origin) {
            compileOptions.add(opt);
            if (origin != null) compileOptionOrigins.add(origin);
            return this;
        }

        /** Merge another {@link BuildConfig} into this one. Used to combine CMake + Makefile results. */
        public Builder mergeFrom(BuildConfig other) {
            for (IncludeGroup g : other.includeGroups) {
                for (int i = 0; i < g.paths.size(); i++) {
                    Entry origin = i < g.origins.size() ? g.origins.get(i) : null;
                    addInclude(g.paths.get(i), g.system, origin);
                }
            }
            for (Map.Entry<String, String> e : other.defines.entrySet()) {
                Entry origin = null;
                // crude origin match: find first Entry whose rawText mentions the same define
                for (Entry o : other.defineOrigins) {
                    if (o.rawText.contains(e.getKey())) { origin = o; break; }
                }
                addDefine(e.getKey(), e.getValue(), origin);
            }
            if (other.languageStandard != null && this.languageStandard == null) {
                setLanguageStandard(other.languageStandard, other.languageStandardOrigin);
            }
            for (int i = 0; i < other.compileOptions.size(); i++) {
                Entry origin = i < other.compileOptionOrigins.size() ? other.compileOptionOrigins.get(i) : null;
                addCompileOption(other.compileOptions.get(i), origin);
            }
            return this;
        }

        public BuildConfig build() { return new BuildConfig(this); }
    }
}