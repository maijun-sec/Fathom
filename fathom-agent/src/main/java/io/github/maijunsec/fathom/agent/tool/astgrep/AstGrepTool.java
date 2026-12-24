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
package io.github.maijunsec.fathom.agent.tool.astgrep;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import io.github.maijunsec.fathom.agent.tool.Tool;
import io.github.maijunsec.fathom.agent.tool.ToolContext;
import io.github.maijunsec.fathom.agent.tool.ToolException;
import io.github.maijunsec.fathom.agent.tool.ToolResult;
import io.github.maijunsec.fathom.tac.TacDemo;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Pure-Java ast-grep-style tool. Walks the Eclipse CDT
 * {@link IASTTranslationUnit} produced by {@code TacDemo.parse}
 * (already on the classpath via {@code fathom-parser}) and emits
 * matches for the supplied kind / text regex.
 *
 * <h2>Parameters</h2>
 * <pre>
 * {
 *   "path":      "src/foo.c",   // file or directory to scan
 *   "kind":      "call_expression", // ast family; "any" matches everything
 *   "textRegex": "^free\\s*\\(",    // optional; matched against raw signature
 *   "language":  "c",               // c | cpp (default "c"); only flavour hint
 *   "limit":     100,               // matches per file (default 100, cap 1000)
 *   "maxDepth":  0                  // 0 == unlimited depth
 * }
 * </pre>
 *
 * <h2>Example agent invocation</h2>
 * <pre>
 * {
 *   "path":      "src/foo.c",
 *   "kind":      "call_expression",
 *   "textRegex": "^\\s*(free|malloc|realloc|calloc)\\s*\\("
 * }
 * </pre>
 *
 * <p>The tool is stateless. Threads: each call parses &amp; walks on
 * the calling thread — fine for the triage use case where one
 * agent run scans at most a handful of files.</p>
 */
public final class AstGrepTool implements Tool {

    /** Identifier advertised to the LLM. Stable across versions. */
    public static final String ID = "ast_grep";

    private static final int DEFAULT_LIMIT = 100;
    private static final int HARD_LIMIT    = 1000;

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String description() {
        return "Search C/C++ source using AST-kind + regex selectors over the "
                + "Eclipse CDT AST. Returns matches as "
                + "{ file, startLine, endLine, matchedText, enclosingKind }.";
    }

    @Override
    public JsonObject parametersSchema() {
        JsonObject schema = new JsonObject();
        schema.addProperty("type", "object");
        schema.addProperty("title", "AstGrepArguments");
        JsonObject props = new JsonObject();

        JsonObject path = new JsonObject();
        path.addProperty("type", "string");
        path.addProperty("description",
                "Path to a .c / .cpp / .h file OR a directory. Required.");
        props.add("path", path);

        JsonObject kind = new JsonObject();
        kind.addProperty("type", "string");
        kind.addProperty("description",
                "AST kind: any | function_definition | call_expression | declaration "
                        + "| statement | expression | name | return_statement "
                        + "| if_statement | binary_expression. Default: any.");
        props.add("kind", kind);

        JsonObject textRegex = new JsonObject();
        textRegex.addProperty("type", "string");
        textRegex.addProperty("description",
                "Optional regex matched against the node's raw source text.");
        props.add("textRegex", textRegex);

        JsonObject language = new JsonObject();
        language.addProperty("type", "string");
        language.addProperty("description",
                "Source language flavour: c | cpp. Default c.");
        props.add("language", language);

        JsonObject limit = new JsonObject();
        limit.addProperty("type", "integer");
        limit.addProperty("description",
                "Maximum matches per file. Default 100; hard cap 1000.");
        props.add("limit", limit);

        JsonObject maxDepth = new JsonObject();
        maxDepth.addProperty("type", "integer");
        maxDepth.addProperty("description",
                "Stop recursing past this AST depth (0 == unlimited).");
        props.add("maxDepth", maxDepth);

        schema.add("properties", props);
        JsonArray required = new JsonArray();
        required.add("path");
        schema.add("required", required);
        return schema;
    }

    @Override
    public ToolResult execute(JsonObject args, ToolContext ctx) {
        Objects.requireNonNull(args, "args");
        Objects.requireNonNull(ctx,   "ctx");

        Path path;
        try {
            path = Path.of(getString(args, "path"));
        } catch (RuntimeException e) {
            throw ToolException.invalidArgs(ID, "path: " + e.getMessage());
        }
        if (!Files.exists(path)) {
            throw ToolException.notFound(ID, path.toString());
        }

        CdtAstQuery.Kind kind = CdtAstQuery.Kind.fromLabel(getString(args, "kind"));
        Pattern textRegex;
        try {
            textRegex = CdtAstQuery.compile(getString(args, "textRegex"));
        } catch (java.util.regex.PatternSyntaxException e) {
            throw ToolException.invalidArgs(ID, "invalid regex: " + e.getMessage());
        }
        // Language is currently advisory; TacDemo.parse auto-detects C vs C++.
        String language  = getString(args, "language");
        if (language == null || language.isBlank()) language = "c";
        int limit        = clampLimit(getInt(args, "limit", DEFAULT_LIMIT));
        int maxDepth     = getInt(args, "maxDepth", 0);

        List<AstGrepMatch> matches = new ArrayList<>();
        List<Path> targets = collectTargetFiles(path);

        for (Path file : targets) {
            String source;
            try {
                source = Files.readString(file, StandardCharsets.UTF_8);
            } catch (IOException ioe) {
                continue;
            }
            IASTTranslationUnit tu;
            try {
                tu = TacDemo.parse(source);
            } catch (RuntimeException re) {
                continue;
            }
            matches.addAll(CdtAstQuery.run(
                    file, tu, kind, textRegex, limit));
            if (matches.size() >= HARD_LIMIT) break;
        }

        if (matches.size() > HARD_LIMIT) {
            matches = matches.subList(0, HARD_LIMIT);
        }

        String text = renderMatches(matches, kind, language, targets.size());
        JsonObject meta = new JsonObject();
        meta.addProperty("matchCount", matches.size());
        meta.addProperty("fileCount",  targets.size());
        meta.addProperty("kind",       kind.name());
        meta.addProperty("language",   language);
        meta.addProperty("truncated",  matches.size() >= HARD_LIMIT);

        return ToolResult.of("ast_grep: " + kind.name(), text, meta);
    }

    // ────────────────────────────── helpers ──────────────────────────────

    private static List<Path> collectTargetFiles(Path root) {
        List<Path> out = new ArrayList<>();
        if (Files.isRegularFile(root)) {
            out.add(root);
            return out;
        }
        try (Stream<Path> walk = Files.walk(root)) {
            walk
                    .filter(Files::isRegularFile)
                    .filter(p -> {
                        String n = p.getFileName().toString().toLowerCase(Locale.ROOT);
                        return n.endsWith(".c") || n.endsWith(".cpp")
                                || n.endsWith(".cc") || n.endsWith(".cxx")
                                || n.endsWith(".h")  || n.endsWith(".hpp")
                                || n.endsWith(".hh") || n.endsWith(".hxx");
                    })
                    .limit(2_000L)
                    .forEach(out::add);
        } catch (IOException ioe) {
            throw ToolException.notFound(ID, root + " (walk failed)");
        }
        return out;
    }

    private static int clampLimit(int n) {
        if (n <= 0)         return DEFAULT_LIMIT;
        if (n > HARD_LIMIT) return HARD_LIMIT;
        return n;
    }

    private static int getInt(JsonObject o, String field, int fallback) {
        if (o == null || !o.has(field) || o.get(field).isJsonNull()) return fallback;
        var el = o.get(field);
        try {
            return el.getAsInt();
        } catch (RuntimeException e) {
            return fallback;
        }
    }

    private static String getString(JsonObject o, String field) {
        if (o == null || !o.has(field) || o.get(field).isJsonNull()) return null;
        try {
            return o.get(field).getAsString();
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String renderMatches(
            List<AstGrepMatch> matches,
            CdtAstQuery.Kind kind,
            String language,
            int scannedFiles) {
        StringBuilder sb = new StringBuilder();
        sb.append("ast_grep kind=").append(kind.name())
          .append(" language=").append(language)
          .append(" files=").append(scannedFiles)
          .append(" matches=").append(matches.size())
          .append('\n');
        for (AstGrepMatch m : matches) {
            sb.append(m.file())
              .append(':').append(m.startLine())
              .append('-').append(m.endLine())
              .append("  [").append(m.enclosingKind()).append("]  ")
              .append(snippet(m.matchedText())).append('\n');
        }
        if (matches.isEmpty()) {
            sb.append("(no matches)\n");
        }
        return sb.toString();
    }

    private static String snippet(String s) {
        if (s == null) return "";
        String trimmed = s.replace('\n', ' ').trim();
        if (trimmed.length() > 200) trimmed = trimmed.substring(0, 197) + "...";
        return trimmed;
    }
}
