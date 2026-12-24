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
package io.github.maijunsec.fathom.cdtparser.compiledb;

import com.google.gson.annotations.SerializedName;

import java.util.List;

/**
 * Pure-Java representation of the clang <em>JSON Compilation Database</em>.
 *
 * <p>Each entry corresponds to one translation unit. We model both
 * {@code arguments} (preferred by the clang spec) and the legacy
 * {@code command} string form, so the loader can handle databases generated
 * by cmake, ninja, bear, intercept-build, scan-build, etc.</p>
 *
 * <p>Spec:
 * <a href="https://clang.llvm.org/docs/JSONCompilationDatabase.html">
 * https://clang.llvm.org/docs/JSONCompilationDatabase.html</a></p>
 */
public final class CompilationDatabase {

    private CompilationDatabase() {}

    /**
     * A single entry in the compilation database.
     *
     * <p>The Gson field aliases accept both the official names and several
     * historical variants actually seen in the wild.</p>
     */
    public static final class Entry {
        /** Working directory of the compilation invocation. Prefer absolute paths. */
        @SerializedName(value = "directory", alternate = {"dir"})
        public String directory;

        /** Source file path (absolute or relative to {@link #directory}). */
        @SerializedName(value = "file", alternate = {"source", "input"})
        public String file;

        /** argv style: tokens as a JSON array. Preferred by the spec. */
        @SerializedName(value = "arguments")
        public List<String> arguments;

        /** Pre-tokenized single string. Used only when {@link #arguments} is not
         *  available. */
        @SerializedName(value = "command")
        public String command;

        /** Optional output path. Not needed for parsing, but kept around. */
        @SerializedName(value = "output")
        public String output;

        /**
         * The compiler the build actually used.
         *
         * <p>An <b>extension</b> field: the JSON Compilation Database
         * specification does not define it, and a consumer that does
         * know it ignores it.  It is written by the compile-command
         * capture tool when it translates a build's commands into clang
         * commands, because the translation replaces the compiler with
         * clang &mdash; and the original compiler is the only thing
         * that knows which target the build was for.</p>
         */
        @SerializedName(value = "compiler")
        public String compiler;

        /**
         * Lazily resolved absolute source path.
         * {@link CompilationDatabaseLoader#toScannerInfo} depends on it
         * being non-null and absolute;
         * {@link CompilationDatabaseLoader#loadFromFile} is responsible
         * for populating it.
         */
        public transient String absoluteFile;
    }
}
