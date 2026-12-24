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
import java.nio.file.Path;

/**
 * Façade that combines {@link CmakeScanner} and {@link MakefileScanner}
 * into a single {@link BuildConfig}. Used by {@link CdtProjectParser}'s
 * folder mode.
 *
 * <p>The two scanners run independently and their results are merged.
 * In case of conflict (same define, same include path) CMake takes
 * precedence &mdash; which matches the convention that CMake is the
 * source of truth on CMake-managed projects, while Makefile values are
 * advisory.</p>
 */
public final class BuildConfigExtractor {

    private BuildConfigExtractor() {}

    /**
     * Build a unified {@link BuildConfig} for the project rooted at
     * {@code root}.
     *
     * <p>Behaviour mirrors {@link ParseOptions#useBuildConfig()}:
     * if false, an empty config is returned.</p>
     */
    public static BuildConfig extract(Path root, ParseOptions options) throws IOException {
        if (!options.useBuildConfig()) return BuildConfig.builder().build();
        if (root == null || !java.nio.file.Files.isDirectory(root)) {
            return BuildConfig.builder().build();
        }
        BuildConfig cmake;
        BuildConfig make;
        try {
            cmake = CmakeScanner.scan(root, options);
        } catch (Exception ex) {
            cmake = BuildConfig.builder().build();
        }
        try {
            make = MakefileScanner.scan(root, options);
        } catch (Exception ex) {
            make = BuildConfig.builder().build();
        }
        // CMake wins; Makefile fills gaps.
        BuildConfig.Builder merged = BuildConfig.builder().mergeFrom(cmake);
        // Only add a Makefile include if CMake didn't already declare it.
        java.util.Set<String> cmakeIncludes = new java.util.HashSet<>();
        for (BuildConfig.IncludeGroup g : cmake.includeGroups()) {
            cmakeIncludes.addAll(g.paths);
        }
        for (BuildConfig.IncludeGroup g : make.includeGroups()) {
            for (String p : g.paths) {
                if (!cmakeIncludes.contains(p)) {
                    // Add to a synthetic origin from the Makefile path.
                    BuildConfig.Entry origin = new BuildConfig.Entry(
                        BuildConfig.Source.MAKEFILE, null, 0,
                        g.system ? "SYSTEM " + p : p);
                    merged.addInclude(p, g.system, origin);
                }
            }
        }
        // Defines: union; CMake wins on conflict.
        java.util.Map<String, String> cmakeDefines = cmake.defines();
        for (var e : make.defines().entrySet()) {
            if (!cmakeDefines.containsKey(e.getKey())) {
                BuildConfig.Entry origin = new BuildConfig.Entry(
                    BuildConfig.Source.MAKEFILE, null, 0,
                    "-D" + e.getKey() + "=" + e.getValue());
                merged.addDefine(e.getKey(), e.getValue(), origin);
            }
        }
        // Language standard: keep CMake if present.
        if (cmake.languageStandard() == null && make.languageStandard() != null) {
            merged.setLanguageStandard(make.languageStandard(), make.languageStandardOrigin());
        }
        // Compile options: union (no conflicts possible).
        for (int i = 0; i < make.compileOptions().size(); i++) {
            String opt = make.compileOptions().get(i);
            BuildConfig.Entry origin = i < make.compileOptionOrigins().size()
                ? make.compileOptionOrigins().get(i)
                : null;
            if (!cmake.compileOptions().contains(opt)) {
                merged.addCompileOption(opt, origin);
            }
        }
        return merged.build();
    }
}