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
package io.github.maijunsec.fathom.tac.translate;

import io.github.maijunsec.fathom.tac.ir.TargetConfig;

/**
 * Configuration that drives the {@link TacBuilder} build process.
 *
 * <p>Includes the target architecture, debug verbosity, language standard
 * (informational), and optimisation level.</p>
 */
public final class TacBuilderConfig {

    public enum LanguageStandard { C99, C11, C17, C23, CXX98, CXX03, CXX11, CXX14, CXX17, CXX20, CXX23, GNU, AUTO }
    public enum OptimizationLevel { NONE, O1, O2, O3, OS, OZ }
    public enum DebugLevel { NONE, COMMENTS, FULL }

    private final TargetConfig target;
    private final LanguageStandard languageStandard;
    private final OptimizationLevel optimizationLevel;
    private final DebugLevel debugLevel;
    private final boolean keepOriginalSource;
    /** R28: whether to inject the full set of builtin macros from
     * CompilerBuiltinMacros (default true). */
    private final boolean injectBuiltinMacros;
    /** R28: whether to parse and inject function-like macros in the source
     * (default true; object-like is always injected). */
    private final boolean injectFunctionLikeMacros;
    /** R88A-1: when {@code true}, a C++ member call
     *  ({@code obj.method(args)}) is lowered with the method name
     *  as the IR callee ({@code Call(dst, "method", args)})
     *  instead of the legacy {@code Call(dst, field_N, args)}
     *  placeholder. Default {@code false} so R86 behaviour is
     *  preserved; the Juliet CWE-23 ifstream/ofstream family
     *  and the abstract sink-families lookup
     *  ({@code ifstream::open}) need this on. */
    private final boolean preserveMemberCallName;
    /** R28: optional header directories to recursively scan for #define
     * injection (default empty). */
    private final java.util.List<String> extraHeaderDirs;

    private TacBuilderConfig(Builder b) {
        this.target = b.target;
        this.languageStandard = b.languageStandard;
        this.optimizationLevel = b.optimizationLevel;
        this.debugLevel = b.debugLevel;
        this.keepOriginalSource = b.keepOriginalSource;
        this.injectBuiltinMacros = b.injectBuiltinMacros;
        this.injectFunctionLikeMacros = b.injectFunctionLikeMacros;
        this.preserveMemberCallName = b.preserveMemberCallName;
        this.extraHeaderDirs = b.extraHeaderDirs == null
                ? java.util.List.of()
                : java.util.List.copyOf(b.extraHeaderDirs);
    }

    public TargetConfig target()              { return target; }
    public LanguageStandard languageStandard() { return languageStandard; }
    public OptimizationLevel optimizationLevel() { return optimizationLevel; }
    public DebugLevel debugLevel()            { return debugLevel; }
    public boolean keepOriginalSource()        { return keepOriginalSource; }
    public boolean injectBuiltinMacros()        { return injectBuiltinMacros; }
    public boolean injectFunctionLikeMacros()  { return injectFunctionLikeMacros; }
    public boolean preserveMemberCallName()    { return preserveMemberCallName; }
    public java.util.List<String> extraHeaderDirs() { return extraHeaderDirs; }

    public Builder toBuilder() { return new Builder(this); }

    public static Builder builder() { return new Builder(); }
    public static final TacBuilderConfig DEFAULT = builder().build();

    public static final class Builder {
        private TargetConfig target = TargetConfig.X86_64_LINUX;
        private LanguageStandard languageStandard = LanguageStandard.AUTO;
        private OptimizationLevel optimizationLevel = OptimizationLevel.NONE;
        private DebugLevel debugLevel = DebugLevel.COMMENTS;
        private boolean keepOriginalSource = false;
        private boolean injectBuiltinMacros = true;
        private boolean injectFunctionLikeMacros = true;
        private boolean preserveMemberCallName = false;
        private java.util.List<String> extraHeaderDirs;

        private Builder() {}
        private Builder(TacBuilderConfig src) {
            this.target = src.target;
            this.languageStandard = src.languageStandard;
            this.optimizationLevel = src.optimizationLevel;
            this.debugLevel = src.debugLevel;
            this.keepOriginalSource = src.keepOriginalSource;
            this.injectBuiltinMacros = src.injectBuiltinMacros;
            this.injectFunctionLikeMacros = src.injectFunctionLikeMacros;
            this.preserveMemberCallName = src.preserveMemberCallName;
            this.extraHeaderDirs = src.extraHeaderDirs;
        }

        public Builder target(TargetConfig t) { this.target = t; return this; }
        public Builder languageStandard(LanguageStandard l) { this.languageStandard = l; return this; }
        public Builder optimizationLevel(OptimizationLevel o) { this.optimizationLevel = o; return this; }
        public Builder debugLevel(DebugLevel d) { this.debugLevel = d; return this; }
        public Builder keepOriginalSource(boolean b) { this.keepOriginalSource = b; return this; }
        public Builder injectBuiltinMacros(boolean b) { this.injectBuiltinMacros = b; return this; }
        public Builder injectFunctionLikeMacros(boolean b) { this.injectFunctionLikeMacros = b; return this; }
        public Builder preserveMemberCallName(boolean b) { this.preserveMemberCallName = b; return this; }
        public Builder extraHeaderDirs(java.util.List<String> dirs) {
            this.extraHeaderDirs = dirs == null ? null : new java.util.ArrayList<>(dirs);
            return this;
        }
        public Builder addExtraHeaderDir(String dir) {
            if (this.extraHeaderDirs == null) this.extraHeaderDirs = new java.util.ArrayList<>();
            this.extraHeaderDirs.add(dir);
            return this;
        }

        public TacBuilderConfig build() { return new TacBuilderConfig(this); }
    }
}