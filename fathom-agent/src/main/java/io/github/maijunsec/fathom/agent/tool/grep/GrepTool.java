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
package io.github.maijunsec.fathom.agent.tool.grep;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import io.github.maijunsec.fathom.agent.tool.Tool;
import io.github.maijunsec.fathom.agent.tool.ToolContext;
import io.github.maijunsec.fathom.agent.tool.ToolException;
import io.github.maijunsec.fathom.agent.tool.ToolResult;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import java.util.stream.Stream;

/**
 * Text-pattern search across one or more files. Mirrors opencode's
 * {@code grep} tool but a bare-bones regex walker (no ripgrep
 * dependency). Used for fast context fetches when AST-shape
 * matching is not needed.
 *
 * <h2>Parameters</h2>
 * <pre>
 * {
 *   "pattern": "free\\(",
 *   "path":    "src/",
 *   "include": "*.c",
 *   "limit":   200
 * }
 * </pre>
 */
public final class GrepTool implements Tool {

    public static final String ID = "grep";

    private static final int DEFAULT_LIMIT = 200;
    private static final int HARD_LIMIT    = 5_000;

    @Override public String id() { return ID; }

    @Override
    public String description() {
        return "Regex search across one or many files. Returns matching lines as "
                + "'file:line: text'. Use for quick context fetches.";
    }

    @Override
    public JsonObject parametersSchema() {
        JsonObject schema = new JsonObject();
        schema.addProperty("type", "object");
        schema.addProperty("title", "GrepArguments");

        JsonObject props = new JsonObject();
        JsonObject pat = new JsonObject();
        pat.addProperty("type", "string");
        pat.addProperty("description", "Java regex. Required.");
        props.add("pattern", pat);

        JsonObject path = new JsonObject();
        path.addProperty("type", "string");
        path.addProperty("description",
                "File or directory. Required. Directory is walked recursively.");
        props.add("path", path);

        JsonObject incl = new JsonObject();
        incl.addProperty("type", "string");
        incl.addProperty("description",
                "Glob filter against file name (e.g., '*.c', '*.{c,h}'). Optional.");
        props.add("include", incl);

        JsonObject limit = new JsonObject();
        limit.addProperty("type", "integer");
        limit.addProperty("description",
                "Max matches across all files. Default " + DEFAULT_LIMIT + ", cap " + HARD_LIMIT + ".");
        props.add("limit", limit);

        schema.add("properties", props);
        JsonArray required = new JsonArray();
        required.add("pattern");
        required.add("path");
        schema.add("required", required);
        return schema;
    }

    @Override
    public ToolResult execute(JsonObject args, ToolContext ctx) {
        Objects.requireNonNull(args, "args");

        String patStr;
        String pathStr;
        try {
            patStr  = args.get("pattern").getAsString();
            pathStr = args.get("path").getAsString();
        } catch (RuntimeException e) {
            throw ToolException.invalidArgs(ID,
                    "pattern/path required: " + e.getMessage());
        }

        Pattern pattern;
        try {
            pattern = Pattern.compile(patStr);
        } catch (PatternSyntaxException pse) {
            throw ToolException.invalidArgs(ID, "bad regex: " + pse.getMessage());
        }

        String include = args.has("include") && !args.get("include").isJsonNull()
                ? args.get("include").getAsString() : null;
        int limit = args.has("limit") && !args.get("limit").isJsonNull()
                ? clamp(args.get("limit").getAsInt())
                : DEFAULT_LIMIT;

        Path root = Path.of(pathStr);
        if (!Files.exists(root)) {
            throw ToolException.notFound(ID, pathStr);
        }

        List<String> hits = new ArrayList<>();
        List<Path> scanned = new ArrayList<>();
        try {
            if (Files.isRegularFile(root)) {
                scan(root, pattern, limit, hits, scanned);
            } else {
                try (Stream<Path> walk = Files.walk(root)) {
                    walk.filter(Files::isRegularFile)
                        .filter(p -> includeMatches(p.getFileName().toString(), include))
                        .limit(2_000L)
                        .forEach(p -> {
                            try {
                                scan(p, pattern, limit, hits, scanned);
                            } catch (IOException ioe) {
                                // Skip unreadable files; the agent
                                // may re-issue with a narrower path.
                            }
                        });
                }
            }
        } catch (IOException ioe) {
            throw ToolException.notFound(ID,
                    pathStr + " (" + ioe.getMessage() + ")");
        }

        boolean truncated = hits.size() >= limit;
        StringBuilder sb = new StringBuilder();
        sb.append("grep pattern=").append(patStr)
          .append(" files=").append(scanned.size())
          .append(" matches=").append(hits.size())
          .append(truncated ? " (truncated)" : "")
          .append('\n');
        for (String h : hits) sb.append(h).append('\n');
        if (hits.isEmpty()) sb.append("(no matches)\n");

        JsonObject meta = new JsonObject();
        meta.addProperty("pattern",   patStr);
        meta.addProperty("matchCount", hits.size());
        meta.addProperty("fileCount",  scanned.size());
        meta.addProperty("truncated",  truncated);
        return ToolResult.of("grep: " + patStr, sb.toString(), meta);
    }

    private static void scan(Path file, Pattern pattern, int budget,
                             List<String> hits, List<Path> scanned) throws IOException {
        if (hits.size() >= budget) return;
        scanned.add(file);
        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        for (int i = 0; i < lines.size(); i++) {
            if (hits.size() >= budget) return;
            if (pattern.matcher(lines.get(i)).find()) {
                hits.add(file + ":" + (i + 1) + ": " + lines.get(i));
            }
        }
    }

    private static boolean includeMatches(String name, String include) {
        if (include == null || include.isBlank()) return true;
        // Convert a tiny subset of globs to regex: *.c, *.{c,h}, prefix*foo
        String regex = include;
        if (regex.startsWith("*.")) {
            String ext = regex.substring(2);
            return name.toLowerCase(Locale.ROOT).endsWith("." + ext.toLowerCase(Locale.ROOT));
        }
        // Fallback: treat include as Java regex.
        return Pattern.matches(regex, name);
    }

    private static int clamp(int n) {
        if (n <= 0)             return DEFAULT_LIMIT;
        if (n > HARD_LIMIT)     return HARD_LIMIT;
        return n;
    }
}
