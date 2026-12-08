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
package org.fathom.clang;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import org.fathom.clang.ast.AstTranslationUnit;
import org.fathom.clang.sidecar.ClangRequest;
import org.fathom.clang.sidecar.ClangSidecarPool;
import org.fathom.clang.translate.ClangTranslator;
import org.fathom.tac.ir.TacBasicBlock;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacProgram;
import org.fathom.tac.translate.TacBuilder;

/**
 * R618 — the C/C++ syntax coverage matrix.
 *
 * <p>The corpus under {@code /org/fathom/clang/features2/} holds one
 * translation unit per language construct, from C90 to C23 and from
 * C++98 to C++23.  This class measures, for every construct, what the
 * two TAC backends actually do with it:</p>
 *
 * <ul>
 *   <li>the <b>Clang backend</b> ({@code fathom-clang}) — the backend
 *       that will carry the modern standards;</li>
 *   <li>the <b>CDT backend</b> ({@code fathom-tac}) — the backend the
 *       Juliet metrics run on, whose parser is the GNU C++ one and
 *       therefore has a hard ceiling well below C23.</li>
 * </ul>
 *
 * <p>For each construct the measurement records</p>
 * <ul>
 *   <li>whether the translation unit parsed without an error;</li>
 *   <li>whether every expected symbol reached the TAC;</li>
 *   <li>whether the lowered body is non-trivial (a construct that
 *       "reaches the TAC" as an empty function analyses nothing);</li>
 *   <li>every degradation marker — the {@code // unhandled ...} comments
 *       the translators emit instead of dropping a construct silently.</li>
 * </ul>
 *
 * <p>The measurement is deliberately separate from the pass/fail
 * decision: {@link R618SyntaxCoverageTest} owns the policy, this class
 * only produces the facts.</p>
 */
public final class R618FeatureMatrix {

    /** One corpus entry. */
    public record Feature(String id, String std, String lang, String file,
                          List<String> symbols, String expect) {
    }

    /**
     * What one backend did with one construct.
     *
     * <p>R235: {@code emptyBodies} names the declared symbols whose
     * function reached the TAC with an <em>empty</em> body.  Before R235
     * the record carried a single program-wide flag, so one function with
     * code was enough to call the whole translation unit non-empty: a
     * construct whose body was erased did not show up, as long as some
     * other function of the same file had code.  That is how the Clang
     * backend's dropping of every C++ try statement went unnoticed.</p>
     */
    public record Backend(String name, boolean parsed, List<String> missingSymbols,
                          List<String> emptyBodies, List<String> markers,
                          List<String> errors) {

        /** True when no declared symbol reached the TAC with an empty body. */
        public boolean bodyNonEmpty() {
            return emptyBodies.isEmpty();
        }
    }

    /** One corpus entry measured on both backends. */
    public record Row(Feature feature, Backend clang, Backend cdt) {

        /**
         * How far the backend got with this construct.
         *
         * <p>The levels are ordered, so a gap list can say "this
         * construct reaches at most level 2" and the gate can check that
         * it still does not reach level 3:</p>
         *
         * <ul>
         *   <li>{@code 0} — the translation unit did not parse;</li>
         *   <li>{@code 1} — it parsed, but a symbol never reached the TAC;</li>
         *   <li>{@code 2} — every symbol reached the TAC, but the body is
         *       empty (nothing inside it is analysed);</li>
         *   <li>{@code 3} — the body is there, but the lowering reported a
         *       degradation;</li>
         *   <li>{@code 4} — fully lowered.</li>
         * </ul>
         */
        public int level(Backend backend) {
            if (!backend.parsed()) {
                return 0;
            }
            if (!backend.missingSymbols().isEmpty()) {
                return 1;
            }
            if (!backend.bodyNonEmpty()) {
                return 2;
            }
            for (String m : backend.markers()) {
                if (isDegradation(m)) {
                    return 3;
                }
            }
            return 4;
        }

        /** True when the backend reached the tier the manifest demands. */
        public boolean meets(Backend backend) {
            int level = level(backend);
            if ("parse".equals(feature.expect())) {
                // The manifest says this construct only has to parse —
                // there is no TAC function to expect from it.
                return level >= 1;
            }
            return level >= 4;
        }
    }

    private R618FeatureMatrix() {}

    // ------------------------------------------------------------ corpus

    /** The corpus directory, located on the classpath. */
    public static Path corpusRoot() {
        URL url = R618FeatureMatrix.class.getResource(
                "/org/fathom/clang/features2/manifest.tsv");
        if (url == null) {
            throw new IllegalStateException(
                    "the R618 feature corpus is missing from the test resources");
        }
        try {
            return Paths.get(url.toURI()).getParent();
        } catch (Exception ex) {
            throw new IllegalStateException("cannot locate the R618 corpus", ex);
        }
    }

    /** Read the manifest. */
    public static List<Feature> loadManifest() {
        Path manifest = corpusRoot().resolve("manifest.tsv");
        List<Feature> out = new ArrayList<>();
        try {
            for (String line : Files.readAllLines(manifest, StandardCharsets.UTF_8)) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                    continue;
                }
                String[] parts = trimmed.split("\t");
                if (parts.length < 6) {
                    throw new IllegalStateException(
                            "malformed manifest row: " + line);
                }
                List<String> symbols = new ArrayList<>();
                if (!parts[4].isEmpty()) {
                    for (String s : parts[4].split(",")) {
                        if (!s.isEmpty()) {
                            symbols.add(s);
                        }
                    }
                }
                out.add(new Feature(parts[0], parts[1], parts[2], parts[3],
                        symbols, parts[5]));
            }
        } catch (IOException ex) {
            throw new UncheckedIOException(ex);
        }
        return out;
    }

    // ------------------------------------------------------- measurement

    /**
     * Measure every construct on both backends.
     *
     * @param pool the Clang sidecar pool; the caller closes it
     */
    public static List<Row> measure(ClangSidecarPool pool) {
        Path root = corpusRoot();
        List<Row> rows = new ArrayList<>();
        for (Feature f : loadManifest()) {
            Path file = root.resolve(f.file());
            String source = read(file);
            Backend clang = measureClang(pool, f, file);
            Backend cdt = measureCdt(f, source);
            rows.add(new Row(f, clang, cdt));
        }
        return rows;
    }

    private static String read(Path file) {
        try {
            return Files.readString(file, StandardCharsets.UTF_8);
        } catch (IOException ex) {
            throw new UncheckedIOException(ex);
        }
    }

    private static Backend measureClang(ClangSidecarPool pool, Feature f, Path file) {
        String std = stdFlag(f.std());
        List<String> args = new ArrayList<>(List.of(
                std, "-nostdinc", "-ferror-limit=0", "-DFATHOM_MODELLED_SKIP_BOOL"));
        List<String> includes = new ArrayList<>();
        Path modeled = org.fathom.clang.parse.ModeledHeaders.directory(f.std());
        if (modeled != null) {
            includes.add(modeled.toString());
        }
        AstTranslationUnit tu;
        try {
            tu = pool.parse(new ClangRequest(file.toAbsolutePath().toString(),
                    args, Map.of(), includes, f.lang()));
        } catch (RuntimeException ex) {
            return new Backend("clang", false, List.of(), List.of(), List.of(),
                    List.of("sidecar failure: " + ex));
        }
        List<String> errors = new ArrayList<>();
        for (AstTranslationUnit.Diagnostic d : tu.diagnostics()) {
            if (d.isError() && !d.system()) {
                errors.add(d.toString());
            }
        }
        TacProgram program;
        try {
            program = ClangTranslator.translate(tu);
        } catch (RuntimeException ex) {
            errors.add("translator failure: " + ex);
            return new Backend("clang", false, List.of(), List.of(), List.of(), errors);
        }
        return analyse("clang", program, f, errors);
    }

    private static Backend measureCdt(Feature f, String source) {
        List<String> errors = new ArrayList<>();
        TacProgram program;
        try {
            // The CDT backend is measured the way the Juliet driver runs
            // it: without an include path, so a file that includes a
            // standard header reports the unresolved include as a parse
            // problem.  That is a property of the CDT include provider,
            // not of the TAC translation.
            IASTTranslationUnit tu =
                    org.fathom.tac.preprocess.MacroAugmentedParser.builder()
                            .withBuiltinDefaults()
                            .withObjectLikeFromSource(source)
                            .withFunctionLikeFromSource(source)
                            .build()
                            .parse(source);
            errors.addAll(cdtParseErrors(tu));
            program = new TacBuilder().build(tu);
        } catch (RuntimeException ex) {
            errors.add("translator failure: " + ex);
            return new Backend("cdt", false, List.of(), List.of(), List.of(), errors);
        }
        return analyse("cdt", program, f, errors);
    }

    /**
     * The CDT parse errors of a translation unit.
     *
     * <p>{@code IASTTranslationUnit} has no {@code getProblems()} in this
     * CDT version, and an {@code ASTVisitor} does not reach the problems
     * that hang off a {@code CPPASTProblemDeclaration} — which is exactly
     * where the parser puts a declaration it could not read.  The tree
     * is therefore walked directly, so a declaration the parser rejected
     * cannot pass as a clean parse.</p>
     */
    private static List<String> cdtParseErrors(IASTTranslationUnit tu) {
        List<String> out = new ArrayList<>();
        collectProblems(tu, out);
        return out;
    }

    private static void collectProblems(org.eclipse.cdt.core.dom.ast.IASTNode node,
                                        List<String> out) {
        if (node == null) {
            return;
        }
        if (node instanceof org.eclipse.cdt.core.dom.ast.IASTProblem p) {
            if (p.isError()) {
                out.add(p.getMessageWithLocation());
            }
            return;
        }
        for (org.eclipse.cdt.core.dom.ast.IASTNode c : node.getChildren()) {
            collectProblems(c, out);
        }
    }

    /** Derive the missing symbols, the empty bodies and the markers. */
    private static Backend analyse(String name, TacProgram program,
                                   Feature f, List<String> errors) {
        Map<String, TacFunction> bySimpleName = new LinkedHashMap<>();
        java.util.Set<String> classParts = new java.util.LinkedHashSet<>();
        List<String> markers = new ArrayList<>();
        for (TacFunction fn : program.functions()) {
            // The qualified name is the one that carries the class: the
            // bare name of a method is `value`, the qualified one is
            // `feat_cpp98_base::value`.
            String qualified = fn.qualifiedName() == null || fn.qualifiedName().isEmpty()
                    ? fn.name() : fn.qualifiedName();
            bySimpleName.putIfAbsent(rawSimpleName(qualified), fn);
            bySimpleName.putIfAbsent(rawSimpleName(fn.name()), fn);
            String classPart = classPart(qualified);
            if (!classPart.isEmpty()) {
                classParts.add(classPart);
            }
            classParts.add(classPart(fn.name()));
            for (var block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (ins instanceof TacInstruction.Comment c) {
                        markers.add(fn.name() + ": " + c.text());
                    }
                }
            }
        }
        List<String> missing = new ArrayList<>();
        List<String> emptyBodies = new ArrayList<>();
        for (String symbol : f.symbols()) {
            // A destructor is spelled `~X` in libclang and in the TAC; a
            // class `X` is reached through the functions that qualify
            // with it.  Both spellings have to be matched exactly, or the
            // check would accept "the class was dropped but its
            // destructor survived" as "the class was lowered".
            boolean found = bySimpleName.containsKey(symbol)
                    || classParts.contains(symbol)
                    || classParts.contains(stripTilde(symbol))
                    || bySimpleName.containsKey("~" + symbol);
            if (!found) {
                missing.add(symbol);
                continue;
            }
            // R235: the body of the function that carries this symbol.
            // A class is reached through its methods, so only a symbol
            // that is a function of its own can have an empty body — and
            // a symbol that names a class as well is one of its members
            // (a constructor), whose body may be empty by design.
            TacFunction fn = bySimpleName.get(symbol);
            if (fn == null) {
                fn = bySimpleName.get("~" + symbol);
            }
            boolean namesAClass = classParts.contains(symbol)
                    || classParts.contains(stripTilde(symbol));
            if (fn != null && !namesAClass && !hasSourceBody(fn)
                    && !isConstructorOrDestructor(fn)) {
                emptyBodies.add(symbol);
            }
        }
        return new Backend(name, errors.isEmpty(), missing, emptyBodies,
                markers, errors);
    }

    /**
     * R235: true when the function is a constructor or a destructor.
     *
     * <p>Both may legitimately have an empty body: a destructor
     * {@code ~X() {}} has nothing to do, and a delegating constructor
     * {@code X() : X(0) {}} puts its work into the initialiser list.
     * Neither is a construct whose code was erased, so neither may be
     * reported as an empty body.</p>
     */
    private static boolean isConstructorOrDestructor(TacFunction fn) {
        String name = fn.name() == null ? "" : fn.name();
        if (name.startsWith("~")) {
            return true;
        }
        String qualified = fn.qualifiedName() == null || fn.qualifiedName().isEmpty()
                ? fn.name() : fn.qualifiedName();
        String simple = rawSimpleName(qualified);
        // A constructor repeats the class it belongs to: `X::X`.  The two
        // backends spell it differently — the Clang backend qualifies the
        // name, the CDT backend does not — so both the qualified name and
        // the enclosing class are checked.
        if (!classPart(qualified).isEmpty() && classPart(qualified).equals(simple)) {
            return true;
        }
        String enclosing = fn.enclosingClass();
        return enclosing != null && !enclosing.isEmpty() && enclosing.equals(simple);
    }

    /**
     * R235: true when the function carries code of its own.
     *
     * <p>The implicit {@code return} that the lowering appends when a
     * function's body falls off the end does not count: it is the only
     * thing a function whose body was erased has left.  It is easy to
     * tell from a source {@code return} &mdash; the lowering appends it
     * in the block just before the exit block, and the exit block exists
     * only when that implicit return was written.</p>
     */
    private static boolean hasSourceBody(TacFunction fn) {
        List<TacBasicBlock> blocks = fn.blocks();
        int exitIndex = -1;
        for (int i = 0; i < blocks.size(); i++) {
            if (TacFunction.EXIT_LABEL.equals(blocks.get(i).label())) {
                exitIndex = i;
                break;
            }
        }
        for (int i = 0; i < blocks.size(); i++) {
            TacBasicBlock block = blocks.get(i);
            List<TacInstruction> ins = block.instructions();
            for (int j = 0; j < ins.size(); j++) {
                TacInstruction x = ins.get(j);
                if (!meaningful(x)) {
                    continue;
                }
                boolean implicitReturn = exitIndex > 0
                        && i == exitIndex - 1
                        && j == ins.size() - 1
                        && x instanceof TacInstruction.Return r
                        && r.value() == null;
                if (implicitReturn) {
                    continue;
                }
                return true;
            }
        }
        return false;
    }

    /**
     * The name without its qualifier; the destructor tilde is kept.
     */
    public static String rawSimpleName(String qualified) {
        int idx = qualified.lastIndexOf("::");
        return idx < 0 ? qualified : qualified.substring(idx + 2);
    }

    /** The name without its qualifier and without the destructor tilde. */
    public static String simpleName(String qualified) {
        return stripTilde(rawSimpleName(qualified));
    }

    /** Remove a leading destructor tilde. */
    public static String stripTilde(String name) {
        return name.startsWith("~") ? name.substring(1) : name;
    }

    /** The qualifier part of a qualified name, or the empty string. */
    public static String classPart(String qualified) {
        int idx = qualified.lastIndexOf("::");
        return idx < 0 ? "" : qualified.substring(0, idx);
    }

    /** True for an instruction that carries information about the code. */
    private static boolean meaningful(TacInstruction ins) {
        return !(ins instanceof TacInstruction.Comment)
                && !(ins instanceof TacInstruction.Nop)
                && !(ins instanceof TacInstruction.Phi)
                && !(ins instanceof TacInstruction.LoopPhi)
                && !(ins instanceof TacInstruction.Label)
                && !(ins instanceof TacInstruction.Goto);
    }

    /** The {@code -std=} flag of a standard level. */
    public static String stdFlag(String std) {
        switch (std) {
            case "c90":   return "-std=c90";
            case "c99":   return "-std=c99";
            case "c11":   return "-std=c11";
            case "c17":   return "-std=c17";
            case "c23":   return "-std=c23";
            case "cpp98": return "-std=c++98";
            case "cpp11": return "-std=c++11";
            case "cpp14": return "-std=c++14";
            case "cpp17": return "-std=c++17";
            case "cpp20": return "-std=c++20";
            case "cpp23": return "-std=c++23";
            default:
                throw new IllegalArgumentException("unknown standard level: " + std);
        }
    }

    // ------------------------------------------------------------ report

    /** Render the matrix as a tab-separated table. */
    public static String toTsv(List<Row> rows) {
        StringBuilder sb = new StringBuilder();
        sb.append("# id\tstd\tlang\texpect\tclang\tcdt\tmissing(cdt)\tmarkers(cdt)\n");
        for (Row r : rows) {
            sb.append(r.feature().id()).append('\t')
              .append(r.feature().std()).append('\t')
              .append(r.feature().lang()).append('\t')
              .append(r.feature().expect()).append('\t')
              .append(status(r.clang())).append('\t')
              .append(status(r.cdt())).append('\t')
              .append(String.join(",", r.cdt().missingSymbols())).append('\t')
              .append(String.join(" | ", r.cdt().markers())).append('\n');
        }
        return sb.toString();
    }

    /** The one-word status of a backend measurement. */
    public static String status(Backend b) {
        if (!b.parsed()) {
            return "PARSE-FAIL";
        }
        if (!b.missingSymbols().isEmpty()) {
            return "MISSING";
        }
        if (!b.bodyNonEmpty()) {
            return "EMPTY";
        }
        if (b.markers().stream().anyMatch(R618FeatureMatrix::isDegradation)) {
            return "DEGRADED";
        }
        return "OK";
    }

    /**
     * Every distinct marker the corpus produced, with how often it
     * occurred and which constructs produced it.
     *
     * <p>This is the raw material for deciding which markers are a
     * <em>degradation</em> (the construct was not fully lowered) and
     * which are merely <em>informational</em> (the translator describes
     * what it did).  A marker is a degradation when the translator says
     * it did not understand something, could not model something, or
     * replaced something with a placeholder.</p>
     */
    public static String markerHistogram(List<Row> rows) {
        Map<String, int[]> counts = new LinkedHashMap<>();
        Map<String, java.util.TreeSet<String>> where = new LinkedHashMap<>();
        for (Row r : rows) {
            for (Backend b : List.of(r.clang(), r.cdt())) {
                for (String m : b.markers()) {
                    String key = b.name() + " | " + m.substring(m.indexOf(": ") + 2);
                    counts.computeIfAbsent(key, k -> new int[1])[0]++;
                    where.computeIfAbsent(key, k -> new java.util.TreeSet<>())
                         .add(r.feature().id());
                }
            }
        }
        StringBuilder sb = new StringBuilder();
        counts.entrySet().stream()
              .sorted((a, b) -> b.getValue()[0] - a.getValue()[0])
              .forEach(e -> sb.append(String.format("%5d  %s%n", e.getValue()[0], e.getKey()))
                              .append("        ").append(where.get(e.getKey())).append('\n'));
        return sb.toString();
    }

    /**
     * True when a marker says that a construct was <em>not</em> fully
     * lowered.
     *
     * <p>The translators emit two kinds of comment.  The informational
     * ones describe what the translator did ("function f entry
     * (qualified=...)", "field v: ordinal 2", "R132-loop: ..."), and the
     * degradation ones say that something was lost ("unhandled
     * expression", "unknown binary op", "placeholder constant",
     * "ordinal unresolved").  Only the second kind must fail the
     * coverage gate — otherwise every lowered function would look
     * degraded.</p>
     *
     * <p>R618 sharpened the split.  A marker that says the construct was
     * <em>translated but approximated</em> — a member read through
     * {@code this}, a template whose instantiations are not analysed, a
     * field whose ordinal is unknown, a range-based {@code for} lowered
     * into a counted loop — is <em>not</em> a syntax gap: the syntax was
     * understood.  Those are reported separately by
     * {@link #isValueLimit(String)}, because they are a question of the
     * value model, not of the syntax coverage.</p>
     */
    public static boolean isDegradation(String marker) {
        String m = marker.toLowerCase(Locale.ROOT);
        // "compound assignment PLUS_ASSIGN lowered via PLUS" is a correct
        // lowering — `a += b` becomes `a = a + b` — and must not count as
        // a degradation, or every function with a compound assignment
        // would look degraded.
        if (m.contains("lowered via")) {
            return false;
        }
        // Something of the construct was not translated at all.
        return m.contains("unhandled") || m.contains("unknown ")
                || m.contains("not supported") || m.contains("not expanded")
                || m.contains("declined") || m.contains("placeholder")
                || m.contains("cannot") || m.contains("not resolved");
    }

    /**
     * True when a marker says that the construct was translated but its
     * <em>value</em> is an approximation.
     *
     * <p>These are limits of the value model, not of the syntax
     * coverage: the construct was parsed and lowered, but the value it
     * carries is unknown (a member read through {@code this}, a field
     * whose ordinal could not be resolved, a template instantiation that
     * libclang does not expose) or the lowering is an approximation (a
     * range-based {@code for} turned into a counted loop, a lambda turned
     * into a nested function).</p>
     */
    public static boolean isValueLimit(String marker) {
        String m = marker.toLowerCase(Locale.ROOT);
        if (isDegradation(m)) {
            return false;
        }
        return m.contains("ordinal unresolved") || m.contains("not modelled")
                || m.contains("not evaluated") || m.contains("rawsig-hack")
                || m.contains("only the pattern body is analysed")
                || m.contains("lowered as") || m.contains("lowered to")
                || m.contains("defaulting to true");
    }

    /** A human-readable summary per standard level. */
    public static Map<String, int[]> summary(List<Row> rows, String backend) {
        Map<String, int[]> out = new LinkedHashMap<>();
        for (Row r : rows) {
            int[] counts = out.computeIfAbsent(r.feature().std(),
                    k -> new int[4]);
            Backend b = "clang".equals(backend) ? r.clang() : r.cdt();
            if (b.parsed() && b.missingSymbols().isEmpty() && b.bodyNonEmpty()) {
                counts[0]++;
            } else if (b.parsed() && b.missingSymbols().isEmpty()) {
                counts[1]++;
            } else if (b.parsed()) {
                counts[2]++;
            } else {
                counts[3]++;
            }
        }
        return out;
    }

    /**
     * Render the matrix as a human-readable report: one block per
     * construct, with the errors and the degradation markers of both
     * backends.
     */
    public static String toDetail(List<Row> rows) {
        StringBuilder sb = new StringBuilder();
        for (Row r : rows) {
            Backend c = r.clang();
            Backend d = r.cdt();
            boolean ok = r.meets(c) && r.meets(d);
            sb.append(ok ? "[ok]   " : "[GAP]  ")
              .append(r.feature().id())
              .append("  std=").append(r.feature().std())
              .append("  expect=").append(r.feature().expect())
              .append('\n');
            sb.append("        file=").append(r.feature().file())
              .append("  symbols=").append(String.join(",", r.feature().symbols()))
              .append('\n');
            describe(sb, "clang", c);
            describe(sb, "cdt  ", d);
        }
        return sb.toString();
    }

    private static void describe(StringBuilder sb, String label, Backend b) {
        sb.append("        ").append(label)
          .append(" status=").append(status(b));
        if (!b.missingSymbols().isEmpty()) {
            sb.append(" missing=").append(String.join(",", b.missingSymbols()));
        }
        sb.append('\n');
        for (String e : b.errors()) {
            sb.append("              ! ").append(e.replace('\n', ' ')).append('\n');
        }
        for (String m : b.markers()) {
            sb.append("              ~ ").append(m.replace('\n', ' ')).append('\n');
        }
    }

    // -------------------------------------------------------------- main

    /**
     * Measure the matrix and write it to a file.
     *
     * <p>Usage: {@code R618FeatureMatrix <output.tsv>}</p>
     */
    public static void main(String[] args) throws Exception {
        Path out = Paths.get(args.length > 0 ? args[0] : "r618-matrix.tsv");
        List<Row> rows;
        try (ClangSidecarPool pool = ClangSidecarPool.start(1)) {
            rows = measure(pool);
        }
        Files.writeString(out, toTsv(rows), StandardCharsets.UTF_8);
        Path detail = out.resolveSibling(out.getFileName() + ".detail.txt");
        Files.writeString(detail, toDetail(rows), StandardCharsets.UTF_8);
        Path hist = out.resolveSibling(out.getFileName() + ".markers.txt");
        Files.writeString(hist, markerHistogram(rows), StandardCharsets.UTF_8);
        System.out.println("wrote " + out.toAbsolutePath());
        System.out.println("wrote " + detail.toAbsolutePath());
        System.out.println("wrote " + hist.toAbsolutePath());
        for (String backend : List.of("clang", "cdt")) {
            System.out.println("--- " + backend + " ---");
            for (Map.Entry<String, int[]> e : summary(rows, backend).entrySet()) {
                System.out.printf(Locale.ROOT, "  %-6s ok=%d empty=%d missing=%d parsefail=%d%n",
                        e.getKey(), e.getValue()[0], e.getValue()[1],
                        e.getValue()[2], e.getValue()[3]);
            }
        }
    }

    /** Read a classpath resource as UTF-8 text. */
    static String resource(String path) {
        try (InputStream in = R618FeatureMatrix.class.getResourceAsStream(path)) {
            if (in == null) {
                throw new IllegalStateException("missing resource " + path);
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException ex) {
            throw new UncheckedIOException(ex);
        }
    }
}
