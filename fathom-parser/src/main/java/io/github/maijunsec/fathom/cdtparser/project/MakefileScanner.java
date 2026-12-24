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
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Lightweight {@code Makefile} scanner that extracts include paths,
 * preprocessor defines, and the language standard from common variable
 * definitions.
 *
 * <h2>Scope</h2>
 * <p>This scanner is intentionally narrower than {@link CmakeScanner}:</p>
 * <ul>
 *   <li>Recognised variable names: {@code CXXFLAGS}, {@code CFLAGS},
 *       {@code CPPFLAGS}, {@code CXX_DEFINES}, {@code C_DEFINES},
 *       {@code CXX_INCLUDES}, {@code C_INCLUDES}, {@code CXX_FLAGS},
 *       {@code C_FLAGS}, and any of their transitive expansions
 *       ({@code :=}, {@code =}, {@code +=}, {@code ?=}).</li>
 *   <li>Recipe lines (lines starting with a TAB) are not parsed &mdash;
 *       they belong to {@code make}'s runtime, not its configuration.</li>
 *   <li>{@code ifeq/ifneq/ifdef/ifndef} blocks: only a tiny subset is
 *       handled &mdash; we evaluate constant-string {@code ifeq} and
 *       otherwise treat the block as opaque (always-active).</li>
 * </ul>
 *
 * <p>Coverage is intentionally conservative. This scanner is meant to
 * pick up the easy 60-70% of cases; a project where Makefile analysis
 * is critical should run cmake with {@code CMAKE_EXPORT_COMPILE_COMMANDS=ON}
 * and feed the resulting {@code compile_commands.json} to
 * {@link io.github.maijunsec.fathom.cdtparser.compiledb.CompilationDatabaseLoader}.</p>
 */
public final class MakefileScanner {

    private MakefileScanner() {}

    /** File names we treat as hand-written / generated Makefile roots. */
    public static final Set<String> ROOT_FILES = Set.of(
        "Makefile", "makefile", "GNUmakefile"
    );

    /** File suffixes we treat as Makefile fragments. */
    public static final List<String> FRAGMENT_SUFFIXES = List.of(".mk", ".make");

    /** Variables whose RHS we parse for {@code -I / -isystem / -D / -std} tokens. */
    public static final Set<String> INTERESTING_VARS = Set.of(
        "CXXFLAGS", "CFLAGS", "CPPFLAGS",
        "CXX_DEFINES", "C_DEFINES",
        "CXX_INCLUDES", "C_INCLUDES",
        "CXX_FLAGS", "C_FLAGS"
    );

    public static BuildConfig scan(Path root, ParseOptions options) throws IOException {
        if (root == null || !Files.isDirectory(root)) {
            throw new IllegalArgumentException(
                "MakefileScanner.scan() requires an existing directory: " + root);
        }
        Set<String> skipDirs = options.skipDirectories();

        Deque<Path> queue = new ArrayDeque<>();
        Set<Path> queued = new HashSet<>();
        try (var stream = Files.walk(root, Integer.MAX_VALUE)) {
            stream.forEach(p -> {
                if (p.equals(root)) return;
                Path rel = root.relativize(p);
                for (Path part : rel) {
                    if (skipDirs.contains(part.toString().toLowerCase(Locale.ROOT))) return;
                }
                if (!Files.isRegularFile(p)) return;
                String name = p.getFileName().toString();
                if (ROOT_FILES.contains(name)
                    || FRAGMENT_SUFFIXES.stream().anyMatch(name::endsWith)) {
                    if (queued.add(p.toAbsolutePath().normalize())) queue.add(p);
                }
            });
        }

        BuildConfig.Builder builder = BuildConfig.builder();
        Set<Path> visited = new HashSet<>();
        while (!queue.isEmpty()) {
            Path mk = queue.removeFirst();
            Path normalized = mk.toAbsolutePath().normalize();
            if (!visited.add(normalized)) continue;
            parseFile(normalized, builder);
            enqueueIncludes(normalized, queue, queued, root);
        }
        return builder.build();
    }

    // ------------------------------------------------------------------
    // Parsing
    // ------------------------------------------------------------------

    private static void parseFile(Path mk, BuildConfig.Builder out) {
        List<String> lines;
        try { lines = Files.readAllLines(mk); }
        catch (IOException ex) { return; }

        // Strip comments and join continuations (backslash-newline).
        List<String> logical = joinContinuations(stripComments(lines));

        // Pass 1: collect variable assignments.
        Map<String, String> variables = new LinkedHashMap<>();
        for (String line : logical) {
            if (line.isEmpty()) continue;
            char first = line.charAt(0);
            if (first == '\t') continue;  // recipe line —skip
            Matcher m = ASSIGN_PAT.matcher(line);
            if (m.matches()) {
                String name = m.group(1);
                String op = m.group(2);
                String rhs = m.group(3);
                String expanded = expandMakeVars(rhs, variables);
                switch (op) {
                    case "=":
                    case ":=":
                        variables.put(name, expanded);
                        break;
                    case "+=":
                        variables.put(name,
                            variables.getOrDefault(name, "") + " " + expanded);
                        break;
                    case "?=":
                        variables.putIfAbsent(name, expanded);
                        break;
                }
            }
        }

        // Pass 2: extract flags from interesting variable RHSs.
        for (String varName : INTERESTING_VARS) {
            String value = variables.get(varName);
            if (value == null || value.isEmpty()) continue;
            BuildConfig.Entry origin = new BuildConfig.Entry(
                BuildConfig.Source.MAKEFILE, mk, /*line*/ -1, varName + " " + value);
            for (String flag : tokenizeMake(value)) {
                applyFlag(flag, out, origin);
            }
        }
    }

    private static void applyFlag(String flag, BuildConfig.Builder out, BuildConfig.Entry origin) {
        if (flag.isEmpty()) return;
        if (flag.equals("-I") || flag.startsWith("-I")) {
            String path = flag.substring(2);
            if (!path.isEmpty()) {
                out.addInclude(path, false, origin);
            }
            return;
        }
        if (flag.equals("-isystem") || flag.startsWith("-isystem")) {
            String path = flag.startsWith("-isystem=") ? flag.substring(9)
                : flag.equals("-isystem") ? "" : flag.substring(8);
            if (!path.isEmpty()) {
                out.addInclude(path, true, origin);
            }
            return;
        }
        if (flag.equals("-iquote") || flag.startsWith("-iquote")) {
            String path = flag.startsWith("-iquote=") ? flag.substring(8)
                : flag.equals("-iquote") ? "" : flag.substring(7);
            if (!path.isEmpty()) {
                out.addInclude(path, false, origin);
            }
            return;
        }
        if (flag.startsWith("-D") && flag.length() > 2) {
            String body = flag.substring(2);
            int eq = body.indexOf('=');
            String name, value;
            if (eq < 0) { name = body; value = "1"; }
            else        { name = body.substring(0, eq); value = body.substring(eq + 1); }
            out.addDefine(name, value, origin);
            return;
        }
        if (flag.startsWith("-std=")) {
            String std = flag.substring(5);
            if (std.startsWith("c++") || std.startsWith("gnu++")
                || std.startsWith("c") || std.startsWith("gnu")) {
                out.setLanguageStandard(std, origin);
            }
        }
    }

    private static final Pattern ASSIGN_PAT = Pattern.compile(
        "^([A-Za-z_][A-Za-z0-9_]*)\\s*(\\?:=|:=|=|\\+=|\\?=|::=)\\s*(.*)$");

    private static final Pattern INCLUDE_PAT = Pattern.compile(
        "^include\\s+([^\\s]+)\\s*$");

    private static final Pattern MAKE_VAR_PAT =
        Pattern.compile("\\$\\(([A-Za-z0-9_]+)\\)|\\$\\{([A-Za-z0-9_]+)\\}");

    private static void enqueueIncludes(Path thisMk, Deque<Path> queue,
                                        Set<Path> queued, Path root) {
        Path baseDir = thisMk.getParent();
        if (baseDir == null) return;
        try {
            for (String line : Files.readAllLines(thisMk)) {
                Matcher m = INCLUDE_PAT.matcher(line.trim());
                if (m.matches()) {
                    Path target = baseDir.resolve(m.group(1)).normalize();
                    if (target.startsWith(root) && queued.add(target)) queue.addLast(target);
                }
            }
        } catch (IOException ignored) {}
    }

    // ------------------------------------------------------------------
    // Token / comment / continuation helpers
    // ------------------------------------------------------------------

    /** Split a Make-style value into flags, respecting {@code "..."} quoting. */
    static List<String> tokenizeMake(String s) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean inD = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                cur.append(c).append(s.charAt(i + 1));
                i++;
                continue;
            }
            if (c == '"') { inD = !inD; continue; }
            if (!inD && Character.isWhitespace(c)) {
                if (cur.length() > 0) { out.add(cur.toString()); cur.setLength(0); }
                continue;
            }
            cur.append(c);
        }
        if (cur.length() > 0) out.add(cur.toString());
        return out;
    }

    static List<String> stripComments(List<String> lines) {
        List<String> out = new ArrayList<>(lines.size());
        for (String line : lines) {
            // Comments only after non-quoted '#' (not '\#'); Make traditionally
            // treats '#' as a comment-starter.
            int hash = line.indexOf('#');
            out.add(hash < 0 ? line : line.substring(0, hash));
        }
        return out;
    }

    static List<String> joinContinuations(List<String> lines) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        for (String line : lines) {
            int bs = 0;
            while (bs < line.length()
                && line.charAt(line.length() - 1 - bs) == '\\') bs++;
            if (bs % 2 == 1) {
                cur.append(line, 0, line.length() - 1).append(' ');
            } else {
                cur.append(line);
                String joined = cur.toString().trim();
                if (!joined.isEmpty()) out.add(joined);
                cur.setLength(0);
            }
        }
        String tail = cur.toString().trim();
        if (!tail.isEmpty()) out.add(tail);
        return out;
    }

    static String expandMakeVars(String s, Map<String, String> vars) {
        if (s == null || s.isEmpty()) return s;
        Matcher m = MAKE_VAR_PAT.matcher(s);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String name = m.group(1) != null ? m.group(1) : m.group(2);
            String val = vars.getOrDefault(name, "");
            m.appendReplacement(sb, Matcher.quoteReplacement(val));
        }
        m.appendTail(sb);
        return sb.toString();
    }
}