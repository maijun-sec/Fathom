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
package io.github.maijunsec.fathom.scan;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

import io.github.maijunsec.fathom.clang.ast.AstTranslationUnit;
import io.github.maijunsec.fathom.clang.parse.ModeledHeaders;
import io.github.maijunsec.fathom.clang.sidecar.ClangRequest;
import io.github.maijunsec.fathom.clang.sidecar.ClangSidecarPool;
import io.github.maijunsec.fathom.clang.translate.ClangTranslator;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.TUCatalogEntry;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R620: convert the whole Juliet corpus to TAC with the Clang frontend
 * and keep the result on disk, while measuring where the time goes.
 *
 * <p>The batch does three things per translation unit:</p>
 * <ol>
 *   <li>parse it with libclang (through the sidecar pool),</li>
 *   <li>lower the AST to TAC with {@link ClangTranslator},</li>
 *   <li>write the TAC to the store directory.</li>
 * </ol>
 *
 * <p>The per-unit timings that make the run analysable are:</p>
 * <ul>
 *   <li>{@code worker_ms} &mdash; what the sidecar measured <em>inside</em> the
 *       Python process (libclang parse, token index, cursor walk),</li>
 *   <li>{@code gson_ms} &mdash; the round trip minus the worker time: the pipe
 *       plus the JSON deserialization plus the Java AST model,</li>
 *   <li>{@code tac_ms} &mdash; the AST to TAC lowering,</li>
 *   <li>{@code write_ms} &mdash; serializing the TAC and writing it out.</li>
 * </ul>
 *
 * <p>Usage:</p>
 * <pre>{@code
 *   java ... io.github.maijunsec.fathom.scan.R620JulietTACBatch \
 *        --root  <juliet-testcases> --out <store> \
 *        [--limit N] [--parallel N] [--threads N] \
 *        [--win32] [--std-c c11] [--std-cxx c++11] \
 *        [--manifest manifest.tsv] [--summary summary.txt]
 * }</pre>
 */
public final class R620JulietTACBatch {

    /** Juliet's own support directory (std_testcase.h and friends). */
    private static final Path JULIET_SUPPORT = Path.of(
            "D:\\work\\tools\\testcase",
            "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
            "C", "testcasesupport");

    /** Juliet's driver files - not test cases. */
    private static final List<String> DRIVER_FILES = List.of(
            "main.cpp", "main_linux.cpp", "testcases.h",
            "io.c", "io.cpp", "std_thread.c", "std_thread.h");

    private R620JulietTACBatch() {}

    /** One line of the manifest. */
    private record Row(String sourceFile,
                       String status,
                       long workerMillis,
                       long gsonMillis,
                       long tacMillis,
                       long writeMillis,
                       int functions,
                       int instructions,
                       long tacBytes,
                       int projectErrors,
                       int allDiagnostics,
                       long sourceBytes,
                       long parseMillis,
                       long tokenMillis,
                       long astMillis,
                       String note) {
        String toTsv() {
            return String.join("\t",
                    sourceFile, status,
                    String.valueOf(workerMillis), String.valueOf(gsonMillis),
                    String.valueOf(tacMillis), String.valueOf(writeMillis),
                    String.valueOf(functions), String.valueOf(instructions),
                    String.valueOf(tacBytes),
                    String.valueOf(projectErrors), String.valueOf(allDiagnostics),
                    String.valueOf(sourceBytes),
                    String.valueOf(parseMillis), String.valueOf(tokenMillis),
                    String.valueOf(astMillis),
                    note == null ? "" : note.replace('\t', ' '));
        }
    }

    public static void main(String[] args) throws Exception {
        Path root = Path.of("D:\\work\\tools\\testcase",
                "Juliet_Test_Suite_v1.3_for_C_Cpp-master", "C", "testcases");
        Path out = Path.of("D:\\work\\tac-store\\juliet-clang");
        int limit = 0;
        int stride = 1;
        int parallel = Math.max(1, Runtime.getRuntime().availableProcessors() / 2);
        int threads = parallel;
        boolean win32 = false;
        boolean headers = true;
        String stdC = "c11";
        String stdCpp = "c++11";
        Path manifest = null;
        Path summary = null;

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--root" -> root = Path.of(args[++i]);
                case "--out" -> out = Path.of(args[++i]);
                case "--limit" -> limit = Integer.parseInt(args[++i]);
                case "--stride" -> stride = Integer.parseInt(args[++i]);
                case "--parallel" -> parallel = Integer.parseInt(args[++i]);
                case "--threads" -> threads = Integer.parseInt(args[++i]);
                case "--win32" -> win32 = true;
                case "--std-c" -> stdC = args[++i];
                case "--std-cxx" -> stdCpp = args[++i];
                case "--manifest" -> manifest = Path.of(args[++i]);
                case "--summary" -> summary = Path.of(args[++i]);
                case "--no-headers" -> headers = false;
                default -> throw new IllegalArgumentException("unknown option: " + args[i]);
            }
        }

        List<Path> files = collect(root);
        if (stride > 1) {
            // Take every stride-th file of the sorted corpus so that a
            // sample spans the whole corpus instead of one CWE family.
            List<Path> picked = new ArrayList<>();
            for (int i = 0; i < files.size(); i += stride) {
                picked.add(files.get(i));
            }
            files = picked;
        }
        if (limit > 0 && files.size() > limit) {
            files = files.subList(0, limit);
        }
        // The option variables are reassigned while the arguments are parsed,
        // so the worker lambda needs its own effectively-final copies.
        final String stdCFinal = stdC;
        final String stdCppFinal = stdCpp;
        final boolean win32Final = win32;
        final Path outFinal = out;
        System.out.println("files        : " + files.size());
        System.out.println("sample       : stride=" + stride + (limit > 0 ? " limit=" + limit : ""));
        System.out.println("root         : " + root);
        System.out.println("out          : " + out);
        System.out.println("parallelism  : " + parallel + " sidecars / " + threads + " threads");
        System.out.println("config       : " + stdC + " / " + stdCpp
                + (win32 ? " / _WIN32" : " / POSIX")
                + (headers ? " / modeled+support headers" : " / no headers"));
        System.out.println();

        Files.createDirectories(out);
        Path modeled = headers ? ModeledHeaders.directory(null) : null;
        List<String> includes = new ArrayList<>();
        if (modeled != null) {
            includes.add(modeled.toString());
        }
        if (headers && Files.isDirectory(JULIET_SUPPORT)) {
            includes.add(JULIET_SUPPORT.toString());
        }
        final List<String> includesFinal = List.copyOf(includes);

        List<Row> rows = Collections.synchronizedList(new ArrayList<>());
        AtomicLong tuCounter = new AtomicLong();
        long wallStart = System.nanoTime();

        try (ClangSidecarPool pool = ClangSidecarPool.start(parallel)) {
            ExecutorService workers = Executors.newFixedThreadPool(threads, r -> {
                Thread t = new Thread(r, "r620-juliet-tac");
                t.setDaemon(true);
                return t;
            });
            CountDownLatch done = new CountDownLatch(files.size());
            Map<String, Long> statusCount = new ConcurrentHashMap<>();
            try {
                for (Path f : files) {
                    workers.submit(() -> {
                        Row row;
                        try {
                            row = process(pool, f, outFinal, stdCFinal, stdCppFinal, win32Final,
                                    includesFinal, tuCounter);
                        } catch (Throwable t) {
                            row = new Row(f.toString(), "EXCEPTION", 0, 0, 0, 0,
                                    0, 0, 0, 0, 0, 0, 0, 0, 0,
                                    t.getClass().getSimpleName() + ": " + t.getMessage());
                        }
                        rows.add(row);
                        statusCount.merge(row.status(), 1L, Long::sum);
                        done.countDown();
                        long n = tuCounter.get();
                        if (n % 2000 == 0) {
                            long secs = (System.nanoTime() - wallStart) / 1_000_000_000L;
                            System.out.println("  " + n + " TUs, " + secs + " s"
                                    + (secs > 0 ? String.format(", %.1f TU/s", n / (double) secs) : ""));
                        }
                    });
                }
                done.await();
            } finally {
                workers.shutdownNow();
            }
            report(rows, statusCount, wallStart, parallel, threads, out, summary);
        }

        if (manifest != null) {
            writeManifest(manifest, rows);
            System.out.println("manifest     : " + manifest);
        }
    }

    /** Parse one file, lower it to TAC and write it to the store. */
    private static Row process(ClangSidecarPool pool, Path file, Path out,
                                String stdC, String stdCpp, boolean win32,
                                List<String> includes, AtomicLong counter)
            throws IOException {
        String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
        boolean cpp = name.endsWith(".cpp");
        String language = cpp ? "c++" : "c";

        List<String> args = new ArrayList<>(List.of(
                "-std=" + (cpp ? stdCpp : stdC),
                "-nostdinc",
                "-ferror-limit=0",
                "-DFATHOM_MODELLED_SKIP_BOOL"));
        if (win32) {
            args.add("-D_WIN32=1");
        }
        Map<String, String> defines = win32
                ? Map.of("_WIN32", "1")
                : Map.of();

        ClangRequest request = new ClangRequest(
                file.toAbsolutePath().toString(), args, defines, includes, language);

        long t0 = System.nanoTime();
        AstTranslationUnit tu = pool.parse(request);
        long t1 = System.nanoTime();
        TacProgram program = ClangTranslator.translate(tu);
        long t2 = System.nanoTime();

        byte[] data = InMemoryGlobalTACStore.serialize(
                new TUCatalogEntry(file.toString(), program, null, 0L));
        long index = counter.getAndIncrement();
        Path tuFile = out.resolve(String.format("tu-%06d.tacb", index));
        try (var stream = Files.newOutputStream(tuFile)) {
            stream.write(java.nio.ByteBuffer.allocate(4).putInt(data.length).array());
            stream.write(data);
        }
        long t3 = System.nanoTime();

        int functions = program.functions().size();
        int instructions = 0;
        for (TacFunction fn : program.functions()) {
            for (var block : fn.blocks()) {
                instructions += block.instructions().size();
            }
        }
        int projectErrors = 0;
        LinkedHashSet<String> errorNotes = new LinkedHashSet<>();
        for (AstTranslationUnit.Diagnostic d : tu.diagnostics()) {
            if (d.isProjectError()) {
                projectErrors++;
                if (errorNotes.size() < 3) {
                    errorNotes.add(d.line() + ":" + d.column() + " " + d.message());
                }
            }
        }

        double workerMs = tu.timings().workerMillis();
        double roundTripMs = (t1 - t0) / 1_000_000.0;
        long sourceBytes = Files.size(file);
        return new Row(file.toString(),
                projectErrors == 0 ? "OK" : "DIAG",
                (long) workerMs,
                (long) Math.max(0.0, roundTripMs - workerMs),
                (long) ((t2 - t1) / 1_000_000.0),
                (long) ((t3 - t2) / 1_000_000.0),
                functions, instructions, data.length,
                projectErrors, tu.diagnostics().size(), sourceBytes,
                (long) tu.timings().parseMillis(),
                (long) tu.timings().tokenMillis(),
                (long) tu.timings().astMillis(),
                errorNotes.isEmpty() ? null : String.join(" | ", errorNotes));
    }

    /** Every runner-eligible source file of the corpus, in a stable order. */
    private static List<Path> collect(Path root) throws IOException {
        List<Path> out = new ArrayList<>();
        try (Stream<Path> s = Files.walk(root)) {
            s.filter(Files::isRegularFile)
                    .filter(p -> {
                        String n = p.getFileName().toString();
                        if (DRIVER_FILES.contains(n.toLowerCase(Locale.ROOT))) {
                            return false;
                        }
                        String l = n.toLowerCase(Locale.ROOT);
                        return l.endsWith(".c") || l.endsWith(".cpp");
                    })
                    .sorted(Comparator.comparing(Path::toString))
                    .forEach(out::add);
        }
        return out;
    }

    private static void writeManifest(Path manifest, List<Row> rows)
            throws IOException {
        if (manifest.getParent() != null) {
            Files.createDirectories(manifest.getParent());
        }
        try (BufferedWriter w = Files.newBufferedWriter(manifest, StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING)) {
            w.write("source\tstatus\tworker_ms\tgson_ms\ttac_ms\twrite_ms"
                    + "\tfunctions\tinstructions\ttac_bytes\tprojectErrors"
                    + "\tdiagnostics\tsource_bytes\tparse_ms\ttoken_ms\tast_ms"
                    + "\tnote\n");
            for (Row r : rows) {
                w.write(r.toTsv());
                w.newLine();
            }
        }
    }

    /** Print the run summary and, optionally, write it to a file. */
    private static void report(List<Row> rows, Map<String, Long> statusCount,
                               long wallStart, int parallel, int threads,
                               Path out, Path summary) throws IOException {
        long wall = (System.nanoTime() - wallStart) / 1_000_000_000L;
        long ok = 0, diag = 0, exc = 0;
        long worker = 0, gson = 0, tac = 0, write = 0, bytes = 0;
        long parse = 0, token = 0, ast = 0, srcBytes = 0;
        int functions = 0, instructions = 0;
        for (Row r : rows) {
            switch (r.status()) {
                case "OK" -> ok++;
                case "DIAG" -> diag++;
                default -> exc++;
            }
            worker += r.workerMillis();
            gson += r.gsonMillis();
            tac += r.tacMillis();
            write += r.writeMillis();
            bytes += r.tacBytes();
            functions += r.functions();
            instructions += r.instructions();
            parse += r.parseMillis();
            token += r.tokenMillis();
            ast += r.astMillis();
            srcBytes += r.sourceBytes();
        }
        long n = Math.max(1, rows.size());
        StringBuilder sb = new StringBuilder();
        sb.append("=== R620 Juliet Clang TAC batch ===\n");
        sb.append("files            : ").append(rows.size()).append('\n');
        sb.append("wall             : ").append(wall).append(" s")
                .append(String.format("  (%.1f files/s)", rows.size() / (double) Math.max(1, wall))).append('\n');
        sb.append("sidecars/threads : ").append(parallel).append(" / ").append(threads).append('\n');
        sb.append("status           : OK=").append(ok).append(" DIAG=").append(diag)
                .append(" EXCEPTION=").append(exc).append('\n');
        sb.append("cpu-seconds (sum of per-file times, over ")
                .append(threads).append(" threads)\n");
        sb.append(String.format("  worker (python): %8.1f s  %5.1f%%  %6.2f ms/file%n",
                worker / 1000.0, 100.0 * worker / Math.max(1, worker + gson + tac + write),
                worker / (double) n));
        sb.append(String.format("  gson+model     : %8.1f s  %5.1f%%  %6.2f ms/file%n",
                gson / 1000.0, 100.0 * gson / Math.max(1, worker + gson + tac + write),
                gson / (double) n));
        sb.append(String.format("  AST -> TAC     : %8.1f s  %5.1f%%  %6.2f ms/file%n",
                tac / 1000.0, 100.0 * tac / Math.max(1, worker + gson + tac + write),
                tac / (double) n));
        sb.append(String.format("  write          : %8.1f s  %5.1f%%  %6.2f ms/file%n",
                write / 1000.0, 100.0 * write / Math.max(1, worker + gson + tac + write),
                write / (double) n));
        sb.append("worker breakdown (libclang side, summed over files)\n");
        sb.append(String.format("  libclang parse : %8.1f s  %5.1f%% of worker  %6.2f ms/file%n",
                parse / 1000.0, 100.0 * parse / Math.max(1, worker),
                parse / (double) n));
        sb.append(String.format("  token index    : %8.1f s  %5.1f%% of worker  %6.2f ms/file%n",
                token / 1000.0, 100.0 * token / Math.max(1, worker),
                token / (double) n));
        sb.append(String.format("  cursor -> AST  : %8.1f s  %5.1f%% of worker  %6.2f ms/file%n",
                ast / 1000.0, 100.0 * ast / Math.max(1, worker),
                ast / (double) n));
        sb.append(String.format("source bytes     : %.1f MB (%.1f KB/file)%n",
                srcBytes / 1024.0 / 1024.0, srcBytes / 1024.0 / n));
        sb.append(String.format("TAC bytes        : %.1f MB (%.1f KB/file)%n",
                bytes / 1024.0 / 1024.0, bytes / 1024.0 / n));
        sb.append(String.format("functions        : %d  (%.1f/file)%n",
                functions, functions / (double) n));
        sb.append(String.format("instructions     : %d  (%.1f/file)%n",
                instructions, instructions / (double) n));
        sb.append("store            : ").append(out).append('\n');
        sb.append("status detail    : ").append(new LinkedHashMap<>(statusCount)).append('\n');
        Map<String, Long> errorKinds = new java.util.HashMap<>();
        for (Row r : rows) {
            if (r.note() == null) {
                continue;
            }
            for (String part : r.note().split(" \\| ")) {
                int sp = part.indexOf(' ');
                String kind = sp > 0 ? part.substring(sp + 1) : part;
                errorKinds.merge(kind, 1L, Long::sum);
            }
        }
        if (!errorKinds.isEmpty()) {
            sb.append("project errors   : ").append(errorKinds.size()).append(" distinct kinds\n");
            errorKinds.entrySet().stream()
                    .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                    .limit(15)
                    .forEach(e -> sb.append(String.format("  %6d  %s%n",
                            e.getValue(), e.getKey())));
        }
        System.out.print(sb);
        if (summary != null) {
            if (summary.getParent() != null) {
                Files.createDirectories(summary.getParent());
            }
            Files.writeString(summary, sb.toString(), StandardCharsets.UTF_8);
        }
    }

    /** Kept for symmetry with the other helpers; never throws. */
    static List<String> driverFiles() {
        return Collections.unmodifiableList(DRIVER_FILES);
    }

    /** Unchecked wrapper used by the lambda in {@code main}. */
    static UncheckedIOException wrap(IOException ex) {
        return new UncheckedIOException(ex);
    }
}
