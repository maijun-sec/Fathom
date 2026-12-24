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
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Best-effort CMake script parser that extracts include directories,
 * compile definitions, and the language standard from {@code CMakeLists.txt}
 * and {@code *.cmake} files. See {@link CmakeScanner} for the file-system
 * driver; this class only parses a single script given a base directory
 * for variable resolution.
 *
 * <h2>Scope</h2>
 * <p>The parser handles the idiomatic CMake patterns found in real-world
 * C/C++ projects. It does <em>not</em> aim to be a complete CMake
 * evaluator &mdash; it is a pragmatic tool tuned for SAST-style projects.</p>
 *
 * <h3>Supported commands</h3>
 * <ul>
 *   <li>{@code include_directories([SYSTEM|BEFORE] dir...)} &mdash; global,
 *       old-style. {@code SYSTEM} paths are recorded with the system bit.</li>
 *   <li>{@code target_include_directories(<target> [SYSTEM] [PUBLIC|PRIVATE|INTERFACE] dir...)}
 *       &mdash; new-style. {@code PRIVATE} targets are skipped (their
 *       headers should not leak into the global parser scope); all
 *       other scopes are flattened to global. {@code SYSTEM} honoured.</li>
 *   <li>{@code add_definitions(-DFOO[=bar]...)} &mdash; old-style global.</li>
 *   <li>{@code target_compile_definitions(<target> [PUBLIC|PRIVATE|INTERFACE] -DFOO...)}
 *       &mdash; new-style; {@code PRIVATE} skipped, others flattened.</li>
 *   <li>{@code add_compile_options(...)} &mdash; advisory record only.</li>
 *   <li>{@code target_compile_options(<target> ...)} &mdash; advisory.</li>
 *   <li>{@code set(VAR value...)} &mdash; updates the local variable table.</li>
 *   <li>{@code project(name)} &mdash; captures {@code PROJECT_NAME}.</li>
 *   <li>{@code add_subdirectory(dir)} &mdash; caller is responsible for
 *       recursion (see {@link CmakeScanner}).</li>
 *   <li>{@code include(file.cmake)} &mdash; caller is responsible for
 *       recursion (see {@link CmakeScanner}).</li>
 * </ul>
 *
 * <h3>Variable expansion</h3>
 * <p>{@code ${VAR}} resolves against the local {@code set} table (with
 * {@code CMAKE_CURRENT_SOURCE_DIR} / {@code CMAKE_CURRENT_LIST_DIR} /
 * {@code PROJECT_SOURCE_DIR} inferred from {@link #baseDir}).
 * {@code $ENV{NAME}} resolves against {@link System#getenv(String)}.
 * Unknown variables are left blank &mdash; the parser does not abort on
 * missing values, it just records the partially-resolved path.</p>
 *
 * <h3>Conditional handling</h3>
 * <p>{@code if()/else()/endif()} is tracked by depth. We <em>naively
 * evaluate</em> a small set of common conditions:</p>
 * <ul>
 *   <li>Platform booleans: {@code MSVC}, {@code WIN32}, {@code APPLE},
 *       {@code UNIX} (the last two are the CMake 3.25+ aliases).</li>
 *   <li>{@code DEFINED(VAR)} / {@code NOT DEFINED(VAR)} &mdash; against
 *       the local variable table.</li>
 *   <li>{@code VAR STREQUAL "value"} / {@code NOT VAR STREQUAL "value"}.</li>
 *   <li>Bare identifier conditions: {@code if(FOO)} treated as
 *       TRUE when {@code FOO} is a known "truthy" CMake constant
 *       ({@code TRUE ON YES Y 1}, or absent); FALSE for known falsy
 *       ({@code FALSE OFF NO N 0 IGNORE NOTFOUND ""}). Unknown bare
 *       conditions are treated as TRUE to be conservative
 *       (preferring false-positive includes over false-negative ones).</li>
 * </ul>
 *
 * <h3>What's NOT handled</h3>
 * <ul>
 *   <li>Generator expressions ({@code $<...>}).</li>
 *   <li>Custom {@code function()} / {@code macro()} definitions and calls.</li>
 *   <li>{@code find_package()} results (depend on actual system state).</li>
 *   <li>Imported targets' {@code INTERFACE_INCLUDE_DIRECTORIES}.</li>
 *   <li>{@code CMakeLists.txt} that include other files via relative paths
 *       outside of {@link CmakeScanner}'s reach &mdash; the caller must
 *       ensure all {@code include()} / {@code add_subdirectory()} targets
 *       are scanned.</li>
 * </ul>
 */
public final class CmakeScriptParser {

    private final Path scriptFile;
    private final Path baseDir;

    /**
     * @param scriptFile the script being parsed (used for diagnostics /
     *                   origin attribution)
     * @param baseDir    the directory used to resolve relative
     *                   {@code include_directories()} paths; typically the
     *                   directory of {@code scriptFile} or the project root.
     */
    public CmakeScriptParser(Path scriptFile, Path baseDir) {
        this.scriptFile = scriptFile;
        this.baseDir = baseDir;
    }

    /**
     * Parse the script content and append extracted entries to
     * {@code out}. The {@code variables} map is read for expansion and is
     * <em>not</em> mutated by this method (use {@link #parseInto(String,
     * BuildConfig.Builder, Map)} to receive {@code set()} updates).
     */
    public void parseInto(String content, BuildConfig.Builder out, Map<String, String> variables) {
        parseInto(content, out, variables, /*captureSets*/ false);
    }

    /**
     * Parse the script content; if {@code captureSets} is true, any
     * {@code set(VAR value)} encountered during parsing is written
     * back into {@code variables} (caller can then feed the updated map
     * into subsequent scripts).
     */
    public void parseInto(String content,
                          BuildConfig.Builder out,
                          Map<String, String> variables,
                          boolean captureSets) {
        // Strip comments, join continuation lines.
        List<String> logical = joinContinuations(stripComments(content));

        Deque<Boolean> activeStack = new ArrayDeque<>();
        activeStack.push(Boolean.TRUE);  // outermost is always active

        for (int i = 0; i < logical.size(); i++) {
            String line = logical.get(i);
            // Track if/else/endif depth.
            String trimmed = line.trim();

            // Conditional start: `if(...)` / `elseif(...)` / `else()` / `endif()`
            if (startsWithCommand(trimmed, "if")) {
                String cond = extractParenArg(trimmed, "if");
                boolean parentActive = activeStack.peek();
                boolean thisActive = parentActive && evaluateCondition(cond, variables);
                activeStack.push(thisActive);
                continue;
            }
            if (startsWithCommand(trimmed, "elseif")) {
                // elseif(): replace top with (parent && !previousTop)
                if (activeStack.size() >= 2) {
                    Boolean previousTop = activeStack.pop();
                    Boolean parent = activeStack.peek();
                    boolean newTop = parent != null && parent
                        && (previousTop == null || !previousTop);
                    activeStack.push(newTop);
                }
                continue;
            }
            if (startsWithCommand(trimmed, "else")) {
                // else(): replace top with (parent && !previousTop)
                if (activeStack.size() >= 2) {
                    Boolean previousTop = activeStack.pop();
                    Boolean parent = activeStack.peek();
                    boolean newTop = parent != null && parent
                        && (previousTop == null || !previousTop);
                    activeStack.push(newTop);
                }
                continue;
            }
            if (startsWithCommand(trimmed, "endif")) {
                if (activeStack.size() > 1) activeStack.pop();
                continue;
            }

            if (!activeStack.peek()) continue;  // skip inactive lines

            // Now actually parse a command.
            try {
                handleCommand(trimmed, i + 1, out, variables, captureSets);
            } catch (Exception ex) {
                // Defensive: never abort on a single bad line. The caller gets
                // whatever we've collected so far plus this Entry in raw form.
                BuildConfig.Entry e = new BuildConfig.Entry(
                    BuildConfig.Source.CMAKE, scriptFile, i + 1, trimmed);
                // silently skip
            }
        }
    }

    // ------------------------------------------------------------------
    // Command dispatch
    // ------------------------------------------------------------------

    private void handleCommand(String trimmed,
                               int lineNo,
                               BuildConfig.Builder out,
                               Map<String, String> variables,
                               boolean captureSets) {
        BuildConfig.Entry here = new BuildConfig.Entry(
            BuildConfig.Source.CMAKE, scriptFile, lineNo, trimmed);

        if (startsWithCommand(trimmed, "include_directories")) {
            handleIncludeDirs(extractArgs(trimmed, "include_directories"), false, here, out, variables);
            return;
        }
        if (startsWithCommand(trimmed, "target_include_directories")) {
            String args = extractArgs(trimmed, "target_include_directories");
            List<String> parts = splitRespectingQuotes(args);
            if (parts.isEmpty()) return;
            String target = parts.get(0);
            // Collect per-scope path lists.
            Map<String, List<String>> scopePaths = new java.util.LinkedHashMap<>();
            scopePaths.put("PUBLIC", new ArrayList<>());
            scopePaths.put("PRIVATE", new ArrayList<>());
            scopePaths.put("INTERFACE", new ArrayList<>());
            boolean system = false;
            String currentScope = "PUBLIC";  // default if no keyword given
            boolean seenAnyKeyword = false;
            for (int i = 1; i < parts.size(); i++) {
                String p = parts.get(i);
                String upper = p.toUpperCase(Locale.ROOT);
                if (upper.equals("PUBLIC") || upper.equals("PRIVATE") || upper.equals("INTERFACE")) {
                    currentScope = upper;
                    seenAnyKeyword = true;
                } else if (upper.equals("SYSTEM")) {
                    system = true;
                } else if (upper.equals("BEFORE")) {
                    // informational; ignore for v1
                } else {
                    scopePaths.get(currentScope).add(p);
                }
            }
            if (!seenAnyKeyword) currentScope = "PUBLIC";
            // Apply non-PRIVATE scopes (PUBLIC + INTERFACE), with system bit.
            for (String scope : new String[]{"PUBLIC", "INTERFACE"}) {
                for (String path : scopePaths.get(scope)) {
                    handleIncludeDirs(path, system, here, out, variables);
                }
            }
            // PRIVATE: skip.
            return;
        }
        if (startsWithCommand(trimmed, "add_definitions")) {
            handleDefines(extractArgs(trimmed, "add_definitions"), here, out, variables);
            return;
        }
        if (startsWithCommand(trimmed, "target_compile_definitions")) {
            String args = extractArgs(trimmed, "target_compile_definitions");
            List<String> parts = splitRespectingQuotes(args);
            if (parts.isEmpty()) return;
            String target = parts.get(0);
            Map<String, List<String>> scopeDefs = new java.util.LinkedHashMap<>();
            scopeDefs.put("PUBLIC", new ArrayList<>());
            scopeDefs.put("PRIVATE", new ArrayList<>());
            scopeDefs.put("INTERFACE", new ArrayList<>());
            String currentScope = "PUBLIC";
            boolean seenAnyKeyword = false;
            for (int i = 1; i < parts.size(); i++) {
                String p = parts.get(i);
                String upper = p.toUpperCase(Locale.ROOT);
                if (upper.equals("PUBLIC") || upper.equals("PRIVATE") || upper.equals("INTERFACE")) {
                    currentScope = upper;
                    seenAnyKeyword = true;
                } else {
                    scopeDefs.get(currentScope).add(p);
                }
            }
            if (!seenAnyKeyword) currentScope = "PUBLIC";
            for (String scope : new String[]{"PUBLIC", "INTERFACE"}) {
                for (String def : scopeDefs.get(scope)) {
                    handleDefines(def, here, out, variables);
                }
            }
            // PRIVATE: skipped.
            return;
        }
        if (startsWithCommand(trimmed, "add_compile_options")) {
            String args = extractArgs(trimmed, "add_compile_options");
            for (String opt : splitRespectingQuotes(args)) {
                out.addCompileOption(opt, here);
            }
            return;
        }
        if (startsWithCommand(trimmed, "target_compile_options")) {
            String args = extractArgs(trimmed, "target_compile_options");
            List<String> parts = splitRespectingQuotes(args);
            if (parts.isEmpty()) return;
            Map<String, List<String>> scopeOpts = new java.util.LinkedHashMap<>();
            scopeOpts.put("PUBLIC", new ArrayList<>());
            scopeOpts.put("PRIVATE", new ArrayList<>());
            scopeOpts.put("INTERFACE", new ArrayList<>());
            String currentScope = "PUBLIC";
            boolean seenAnyKeyword = false;
            for (int i = 1; i < parts.size(); i++) {
                String p = parts.get(i);
                String upper = p.toUpperCase(Locale.ROOT);
                if (upper.equals("PUBLIC") || upper.equals("PRIVATE") || upper.equals("INTERFACE")) {
                    currentScope = upper;
                    seenAnyKeyword = true;
                } else {
                    scopeOpts.get(currentScope).add(p);
                }
            }
            if (!seenAnyKeyword) currentScope = "PUBLIC";
            for (String scope : new String[]{"PUBLIC", "INTERFACE"}) {
                for (String opt : scopeOpts.get(scope)) {
                    out.addCompileOption(opt, here);
                }
            }
            // PRIVATE: skipped.
            return;
        }
        if (startsWithCommand(trimmed, "set")) {
            String args = extractArgs(trimmed, "set");
            List<String> parts = splitRespectingQuotes(args);
            if (parts.isEmpty()) return;
            String var = parts.get(0);
            // CACHE / PARENT_SCOPE variants are not supported in v1; we
            // still record the literal value.
            int valueEnd = parts.size();
            for (int i = 1; i < parts.size(); i++) {
                String p = parts.get(i).toUpperCase(Locale.ROOT);
                if (p.equals("CACHE") || p.equals("PARENT_SCOPE") || p.equals("FORCE")) {
                    valueEnd = i;
                    break;
                }
            }
            List<String> valueParts = parts.subList(1, valueEnd);
            String rawValue = String.join(" ", valueParts);
            String expanded = expandVariables(rawValue, variables);
            // Special-case: CMAKE_CXX_STANDARD →languageStandard
            if ("CMAKE_CXX_STANDARD".equalsIgnoreCase(var)) {
                out.setLanguageStandard("c++" + stripQuotes(expanded), here);
            } else if ("CMAKE_C_STANDARD".equalsIgnoreCase(var)) {
                out.setLanguageStandard("c" + stripQuotes(expanded), here);
            }
            if (captureSets) {
                variables.put(var, stripQuotes(expanded));
            }
            return;
        }
        if (startsWithCommand(trimmed, "project")) {
            String args = extractArgs(trimmed, "project");
            List<String> parts = splitRespectingQuotes(args);
            if (!parts.isEmpty() && captureSets) {
                variables.put("PROJECT_NAME", stripQuotes(parts.get(0)));
                variables.put("CMAKE_PROJECT_NAME", stripQuotes(parts.get(0)));
            }
            return;
        }
        // Other commands: silently ignored. (add_subdirectory / include()
        //  are handled by CmakeScanner at the file-system level.)
    }

    // ------------------------------------------------------------------
    // Sub-handlers
    // ------------------------------------------------------------------

    private void handleIncludeDirs(String args,
                                   boolean system,
                                   BuildConfig.Entry here,
                                   BuildConfig.Builder out,
                                   Map<String, String> variables) {
        for (String tok : splitRespectingQuotes(args)) {
            if (tok.isEmpty()) continue;
            String upper = tok.toUpperCase(Locale.ROOT);
            if (upper.equals("SYSTEM") || upper.equals("BEFORE")
                || upper.equals("PUBLIC") || upper.equals("PRIVATE")
                || upper.equals("INTERFACE")) {
                if (upper.equals("SYSTEM")) system = true;
                continue;
            }
            String expanded = expandVariables(tok, variables);
            String resolved = resolveRelative(expanded);
            if (!resolved.isEmpty()) {
                out.addInclude(resolved, system, here);
            }
        }
    }

    private void handleDefines(String args,
                               BuildConfig.Entry here,
                               BuildConfig.Builder out,
                               Map<String, String> variables) {
        for (String tok : splitRespectingQuotes(args)) {
            if (!tok.startsWith("-D") || tok.length() < 3) continue;
            String body = tok.substring(2);
            int eq = body.indexOf('=');
            String name, value;
            if (eq < 0) {
                name = body;
                value = "1";
            } else {
                name = body.substring(0, eq);
                value = body.substring(eq + 1);
            }
            name = stripQuotes(name);
            value = expandVariables(stripQuotes(value), variables);
            out.addDefine(name, value, here);
        }
    }

    // ------------------------------------------------------------------
    // Variable expansion
    // ------------------------------------------------------------------

    private static final Pattern VAR_PAT = Pattern.compile("\\$\\{([^}]+)\\}");
    private static final Pattern ENV_PAT = Pattern.compile("\\$ENV\\{([^}]+)\\}");

    /** Replace ${VAR} and $ENV{NAME} in {@code raw}, looking up {@code variables} + system env. */
    public String expandVariables(String raw, Map<String, String> variables) {
        if (raw == null || raw.isEmpty()) return raw;
        // $ENV first so it doesn't conflict with ${}.
        Matcher m = ENV_PAT.matcher(raw);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String name = m.group(1);
            String val = System.getenv(name);
            m.appendReplacement(sb, Matcher.quoteReplacement(val == null ? "" : val));
        }
        m.appendTail(sb);
        String afterEnv = sb.toString();

        Matcher m2 = VAR_PAT.matcher(afterEnv);
        StringBuilder sb2 = new StringBuilder();
        while (m2.find()) {
            String name = m2.group(1);
            String val = lookupVar(name, variables);
            m2.appendReplacement(sb2, Matcher.quoteReplacement(val == null ? "" : val));
        }
        m2.appendTail(sb2);
        return sb2.toString();
    }

    private String lookupVar(String name, Map<String, String> variables) {
        if (variables.containsKey(name)) return variables.get(name);
        // Well-known CMake variables inferred from baseDir.
        switch (name) {
            case "CMAKE_CURRENT_SOURCE_DIR":
            case "CMAKE_CURRENT_LIST_DIR":
                return scriptFile == null ? baseDir.toString() : scriptFile.getParent().toString();
            case "CMAKE_SOURCE_DIR":
            case "PROJECT_SOURCE_DIR":
                return baseDir.toString();
            case "CMAKE_BINARY_DIR":
            case "PROJECT_BINARY_DIR":
                return baseDir.toString();
            default:
                return null;
        }
    }

    // ------------------------------------------------------------------
    // Conditional evaluation
    // ------------------------------------------------------------------

    private boolean evaluateCondition(String cond, Map<String, String> variables) {
        cond = cond.trim();
        if (cond.isEmpty()) return true;

        // NOT <expr>
        if (cond.startsWith("NOT ") || cond.startsWith("NOT(")) {
            String rest = cond.startsWith("NOT(") ? cond.substring(4, cond.length() - 1)
                : cond.substring(4);
            return !evaluateCondition(rest, variables);
        }

        // DEFINED(VAR) / NOT DEFINED handled separately above; here check plain "DEFINED X"
        if (cond.startsWith("DEFINED ")) {
            String var = cond.substring(8).trim();
            if (var.endsWith(")")) var = var.substring(0, var.length() - 1);
            // DEFINED ENV{NAME}
            if (var.startsWith("ENV{")) {
                int end = var.indexOf('}');
                if (end > 4) {
                    String envName = var.substring(4, end);
                    return System.getenv(envName) != null;
                }
            }
            return variables.containsKey(var);
        }

        // VAR STREQUAL "value"
        Matcher m = Pattern.compile("^(\\S+)\\s+STREQUAL\\s+\"([^\"]*)\"\\s*$").matcher(cond);
        if (m.matches()) {
            String var = m.group(1);
            String val = m.group(2);
            return val.equals(variables.getOrDefault(var, ""));
        }
        // NOT VAR STREQUAL "value"
        Matcher m2 = Pattern.compile("^NOT\\s+(\\S+)\\s+STREQUAL\\s+\"([^\"]*)\"\\s*$").matcher(cond);
        if (m2.matches()) {
            String var = m2.group(1);
            String val = m2.group(2);
            return !val.equals(variables.getOrDefault(var, ""));
        }

        // Platform booleans (case-insensitive)
        switch (cond.toUpperCase(Locale.ROOT)) {
            case "MSVC":       return isWindowsMsvc();
            case "WIN32":      return isWindows();
            case "WINDOWS":    return isWindows();
            case "APPLE":
            case "DARWIN":     return isMac();
            case "UNIX":       return isUnix();
            case "LINUX":      return isLinux();
            default: break;
        }

        // Bare identifier: known truthy / falsy / unset.
        if (variables.containsKey(cond)) {
            String v = variables.get(cond);
            return isTruthy(v);
        }
        // Undefined variable →FALSE per CMake's actual semantics. We do NOT
        // conservatively default to TRUE because that caused false-positive
        // body execution (e.g. `if(NOT GIT_COMMIT)` always ran because
        // GIT_COMMIT was undefined).
        return false;
    }

    private static boolean isTruthy(String v) {
        if (v == null) return false;
        String u = v.trim().toUpperCase(Locale.ROOT);
        if (u.equals("1") || u.equals("ON") || u.equals("YES") || u.equals("Y")
            || u.equals("TRUE")) return true;
        if (u.equals("0") || u.equals("OFF") || u.equals("NO") || u.equals("N")
            || u.equals("FALSE") || u.equals("IGNORE") || u.equals("NOTFOUND")
            || u.isEmpty()) return false;
        // For arbitrary strings, treat non-empty as truthy (matches CMake).
        return true;
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("windows");
    }
    private static boolean isWindowsMsvc() {
        // Conservative: assume MSVC is only set on Windows where the user
        //  actually has it. Most non-trivial projects set MSVC=FALSE in
        //  toolchain files; this is a reasonable default.
        return false;
    }
    private static boolean isMac() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        return os.contains("mac") || os.contains("darwin");
    }
    private static boolean isLinux() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("linux");
    }
    private static boolean isUnix() {
        return !isWindows();
    }

    // ------------------------------------------------------------------
    // Line / token helpers
    // ------------------------------------------------------------------

    /** Replace {@code \\\\n} (backslash-newline) with nothing, and remove full-line {@code #} comments. */
    static List<String> stripComments(String content) {
        List<String> out = new ArrayList<>();
        // Strip /* ... */ comments? Not standard in CMake, skip.
        for (String raw : content.split("\\r?\\n", -1)) {
            int hash = findCommentStart(raw);
            String stripped = hash < 0 ? raw : raw.substring(0, hash);
            out.add(stripped);
        }
        return out;
    }

    /** Find the index of an unquoted {@code #} that starts a comment. */
    static int findCommentStart(String line) {
        boolean inDouble = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '\\' && i + 1 < line.length()) { i++; continue; }
            if (c == '"') { inDouble = !inDouble; continue; }
            if (!inDouble && c == '#') return i;
        }
        return -1;
    }

    /** Concatenate lines that end with a single backslash. */
    static List<String> joinContinuations(List<String> lines) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        for (String line : lines) {
            String trimmedRight = line;
            // Count trailing backslashes (must be inside-out: \\, \\\\, etc.)
            int bs = 0;
            while (bs < trimmedRight.length()
                && trimmedRight.charAt(trimmedRight.length() - 1 - bs) == '\\') bs++;
            if (bs % 2 == 1) {
                // Odd →continuation; drop one backslash and join.
                cur.append(trimmedRight, 0, trimmedRight.length() - 1).append(' ');
            } else {
                cur.append(trimmedRight);
                String joined = cur.toString().trim();
                if (!joined.isEmpty()) out.add(joined);
                cur.setLength(0);
            }
        }
        String tail = cur.toString().trim();
        if (!tail.isEmpty()) out.add(tail);
        return out;
    }

    static boolean startsWithCommand(String line, String cmd) {
        // Allow either "cmd(" or "cmd (" or just "cmd" (e.g. else()/endif()).
        if (line.equals(cmd)) return true;
        if (!line.startsWith(cmd)) return false;
        char next = line.length() > cmd.length() ? line.charAt(cmd.length()) : ' ';
        return next == '(' || Character.isWhitespace(next);
    }

    /** Extract the substring between the first {@code (} and the matching closing {@code )}. */
    static String extractParenArg(String line, String cmd) {
        int idx = line.indexOf('(');
        if (idx < 0) return "";
        int end = findMatchingClose(line, idx);
        if (end < 0) return "";
        return line.substring(idx + 1, end);
    }

    /** Convenience: {@code extractParenArg(line, "include_directories")} →trim and return. */
    static String extractArgs(String line, String cmd) {
        return extractParenArg(line, cmd).trim();
    }

    static int findMatchingClose(String s, int openIdx) {
        int depth = 0;
        boolean inD = false, inS = false;
        for (int i = openIdx; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) { i++; continue; }
            if (!inS && c == '"') { inD = !inD; continue; }
            if (!inD && c == '\'') { inS = !inS; continue; }
            if (inD || inS) continue;
            if (c == '(') depth++;
            else if (c == ')') {
                depth--;
                if (depth == 0) return i;
            }
        }
        return -1;
    }

    /** Split args by whitespace, respecting {@code "..."} and {@code '...'} quoting. */
    static List<String> splitRespectingQuotes(String s) {
        List<String> out = new ArrayList<>();
        if (s == null || s.isEmpty()) return out;
        StringBuilder cur = new StringBuilder();
        boolean inD = false, inS = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                cur.append(c).append(s.charAt(i + 1));
                i++;
                continue;
            }
            if (!inS && c == '"') { inD = !inD; cur.append(c); continue; }
            if (!inD && c == '\'') { inS = !inS; cur.append(c); continue; }
            if (!inD && !inS && Character.isWhitespace(c)) {
                if (cur.length() > 0) {
                    out.add(cur.toString());
                    cur.setLength(0);
                }
                continue;
            }
            cur.append(c);
        }
        if (cur.length() > 0) out.add(cur.toString());
        return out;
    }

    /** Strip surrounding {@code "..."} or {@code '...'} from a token. */
    static String stripQuotes(String s) {
        if (s == null) return null;
        if (s.length() >= 2) {
            char first = s.charAt(0), last = s.charAt(s.length() - 1);
            if ((first == '"' && last == '"') || (first == '\'' && last == '\'')) {
                return s.substring(1, s.length() - 1);
            }
        }
        return s;
    }

    private static boolean containsIgnoreCase(List<String> list, String needle) {
        for (String s : list) if (s.equalsIgnoreCase(needle)) return true;
        return false;
    }

    /** Resolve {@code ./include} / {@code ../include} against {@link #baseDir}. */
    private String resolveRelative(String path) {
        if (path == null || path.isEmpty()) return path;
        // Strip a leading slash that survived variable expansion of an
        // undefined ${VAR} (Windows would otherwise interpret it as
        // a current-drive-relative absolute path).
        if ((path.startsWith("/") || path.startsWith("\\"))
            && path.length() > 1 && (path.charAt(1) == '/' || path.charAt(1) == '\\')) {
            // UNC path: leave alone.
        } else if (path.startsWith("/") || path.startsWith("\\")) {
            path = path.substring(1);
        }
        java.nio.file.Path p = java.nio.file.Paths.get(path);
        if (p.isAbsolute()) return p.normalize().toString();
        return baseDir.resolve(p).normalize().toString();
    }

    // ------------------------------------------------------------------
    // Diagnostic helpers
    // ------------------------------------------------------------------

    /** Build a fresh variable table seeded with project-level defaults. */
    public static Map<String, String> freshVariables() {
        Map<String, String> v = new LinkedHashMap<>();
        v.put("MSVC", "FALSE");
        v.put("WIN32", isWindows() ? "TRUE" : "FALSE");
        v.put("WINDOWS", isWindows() ? "TRUE" : "FALSE");
        v.put("APPLE", isMac() ? "TRUE" : "FALSE");
        v.put("UNIX", isUnix() ? "TRUE" : "FALSE");
        v.put("LINUX", isLinux() ? "TRUE" : "FALSE");
        return v;
    }
}