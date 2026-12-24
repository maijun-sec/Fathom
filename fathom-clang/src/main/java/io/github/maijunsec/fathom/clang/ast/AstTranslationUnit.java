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
package io.github.maijunsec.fathom.clang.ast;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

/**
 * The translation unit the Clang sidecar produced for one source file.
 */
public final class AstTranslationUnit {

    /**
     * One Clang diagnostic.
     *
     * @param severity {@code ignored}, {@code note}, {@code warning},
     *                 {@code error} or {@code fatal}
     * @param message  the diagnostic text
     * @param line     1-based line, or {@code -1}
     * @param column   1-based column, or {@code -1}
     * @param file     the file the diagnostic is about, or {@code ""}
     * @param system   true when the diagnostic comes from a system include
     *                 directory — that is, from the build environment
     *                 rather than from the analysed project
     */
    public record Diagnostic(String severity, String message, int line, int column,
                             String file, boolean system) {
        /** The four-component form, kept for callers that predate the file. */
        public Diagnostic(String severity, String message, int line, int column) {
            this(severity, message, line, column, "", false);
        }

        /** True when the diagnostic is an error or a fatal error. */
        public boolean isError() {
            return "error".equals(severity) || "fatal".equals(severity);
        }

        /**
         * True when the diagnostic is an error of the <em>project</em>.
         *
         * <p>An error inside a system header is not the project's problem:
         * the compiler's own intrinsics headers, for example, are
         * gcc-specific and make clang complain about every intrinsic call
         * in them.</p>
         */
        public boolean isProjectError() {
            return isError() && !system;
        }

        @Override
        public String toString() {
            return severity + " " + line + ":" + column + " " + message;
        }
    }

    /**
     * The per-phase timings the sidecar measured inside the worker
     * process (R620).
     *
     * @param parseMillis  the libclang parse
     * @param tokenMillis  building the token index
     * @param astMillis    the cursor walk that produces the AST nodes
     */
    public record Timings(double parseMillis, double tokenMillis, double astMillis) {
        /** The zero timings, used when the worker did not report any. */
        public static final Timings NONE = new Timings(0, 0, 0);

        /** Total time the worker spent on the translation unit. */
        public double workerMillis() {
            return parseMillis + tokenMillis + astMillis;
        }
    }

    private final String file;
    private final String language;
    private final List<Diagnostic> diagnostics;
    private final List<AstNode> declarations;
    private final JsonObject records;
    private final Timings timings;

    private AstTranslationUnit(String file, String language,
                               List<Diagnostic> diagnostics,
                               List<AstNode> declarations,
                               JsonObject records,
                               Timings timings) {
        this.file = file;
        this.language = language;
        this.diagnostics = Collections.unmodifiableList(diagnostics);
        this.declarations = Collections.unmodifiableList(declarations);
        this.records = records;
        this.timings = timings == null ? Timings.NONE : timings;
    }

    /** Parse the {@code ast} object of a sidecar response. */
    public static AstTranslationUnit fromJson(JsonObject ast) {
        if (ast == null) {
            throw new IllegalArgumentException("ast is null");
        }
        String file = str(ast, "file", "");
        String language = str(ast, "lang", "c");

        List<Diagnostic> diagnostics = new ArrayList<>();
        JsonElement diagEl = ast.get("diagnostics");
        if (diagEl != null && diagEl.isJsonArray()) {
            for (JsonElement item : diagEl.getAsJsonArray()) {
                if (!item.isJsonObject()) {
                    continue;
                }
                JsonObject d = item.getAsJsonObject();
                diagnostics.add(new Diagnostic(
                        str(d, "sev", "?"),
                        str(d, "msg", ""),
                        intOf(d, "line", -1),
                        intOf(d, "col", -1),
                        str(d, "file", ""),
                        boolOf(d, "sys")));
            }
        }

        List<AstNode> decls = new ArrayList<>();
        JsonElement declEl = ast.get("decls");
        if (declEl != null && declEl.isJsonArray()) {
            JsonArray arr = declEl.getAsJsonArray();
            for (JsonElement item : arr) {
                if (item.isJsonObject()) {
                    decls.add(AstNode.of(item.getAsJsonObject()));
                }
            }
        }

        JsonElement recEl = ast.get("records");
        JsonObject records = (recEl != null && recEl.isJsonObject())
                ? recEl.getAsJsonObject() : new JsonObject();

        JsonElement timeEl = ast.get("timings");
        Timings timings = Timings.NONE;
        if (timeEl != null && timeEl.isJsonObject()) {
            JsonObject t = timeEl.getAsJsonObject();
            timings = new Timings(
                    doubleOf(t, "parse_ms"),
                    doubleOf(t, "token_ms"),
                    doubleOf(t, "ast_ms"));
        }

        return new AstTranslationUnit(file, language, diagnostics, decls, records, timings);
    }

    private static String str(JsonObject o, String name, String def) {
        JsonElement e = o.get(name);
        return (e == null || e.isJsonNull()) ? def : e.getAsString();
    }

    private static int intOf(JsonObject o, String name, int def) {
        JsonElement e = o.get(name);
        if (e == null || e.isJsonNull()) {
            return def;
        }
        try {
            return e.getAsInt();
        } catch (RuntimeException ex) {
            return def;
        }
    }

    private static boolean boolOf(JsonObject o, String name) {
        JsonElement e = o.get(name);
        return e != null && !e.isJsonNull() && e.getAsBoolean();
    }

    private static double doubleOf(JsonObject o, String name) {
        JsonElement e = o.get(name);
        if (e == null || e.isJsonNull()) {
            return 0.0;
        }
        try {
            return e.getAsDouble();
        } catch (RuntimeException ex) {
            return 0.0;
        }
    }

    /**
     * The per-phase timings the worker measured inside its own process.
     *
     * <p>{@link Timings#NONE} when the worker did not report any (an
     * older worker, or a response that was assembled by hand).</p>
     */
    public Timings timings() {
        return timings;
    }

    /** Absolute path of the parsed file. */
    public String file() {
        return file;
    }

    /** {@code "c"} or {@code "c++"}. */
    public String language() {
        return language;
    }

    /** Clang diagnostics for the parse. */
    public List<Diagnostic> diagnostics() {
        return diagnostics;
    }

    /** Top-level declarations of the main file. */
    public List<AstNode> declarations() {
        return declarations;
    }

    /**
     * Record layouts keyed by record name, harvested from every record
     * declaration in the translation unit (including the ones that come
     * from included headers).
     */
    public JsonObject records() {
        return records;
    }

    /**
     * The translation unit as the JSON object the sidecar produced.
     *
     * <p>Rebuilt from the parsed model: every declaration contributes
     * the raw JSON behind its {@link AstNode}, the record layouts are
     * kept verbatim, and the diagnostics are rendered back into the
     * worker's own field names. The result is the {@code ast} object of
     * the sidecar response — which is what {@code DumpAst} prints.</p>
     *
     * <p>This exists so that the intermediate representation between
     * libclang and the TAC is inspectable: without it the compact AST
     * is a wire format that only ever appears inside the sidecar
     * process.</p>
     */
    public JsonObject toJson() {
        JsonObject out = new JsonObject();
        out.addProperty("file", file);
        out.addProperty("lang", language);
        JsonArray diags = new JsonArray();
        for (Diagnostic d : diagnostics) {
            JsonObject o = new JsonObject();
            o.addProperty("sev", d.severity());
            o.addProperty("msg", d.message());
            o.addProperty("line", d.line());
            o.addProperty("col", d.column());
            o.addProperty("file", d.file());
            o.addProperty("sys", d.system());
            diags.add(o);
        }
        out.add("diagnostics", diags);
        JsonArray decls = new JsonArray();
        for (AstNode decl : declarations) {
            decls.add(decl.json());
        }
        out.add("decls", decls);
        out.add("records", records);
        if (timings != Timings.NONE) {
            JsonObject t = new JsonObject();
            t.addProperty("parse_ms", timings.parseMillis());
            t.addProperty("token_ms", timings.tokenMillis());
            t.addProperty("ast_ms", timings.astMillis());
            out.add("timings", t);
        }
        return out;
    }

    @Override
    public String toString() {
        return "AstTranslationUnit(" + file + ", " + declarations.size() + " decls)";
    }
}
