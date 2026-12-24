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
package io.github.maijunsec.fathom.clang.sidecar;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.concurrent.atomic.AtomicInteger;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import io.github.maijunsec.fathom.clang.ast.AstTranslationUnit;
import io.github.maijunsec.fathom.clang.ast.ClangCensus;

/**
 * One resident Clang sidecar process.
 *
 * <p>The worker is a Python script that talks to libclang.  It reads one
 * JSON request per line from stdin and answers with one JSON response per
 * line on stdout.</p>
 *
 * <p>libclang keeps process-global state, so a single process can only
 * run one parse at a time.  That is exactly why the sidecar exists: the
 * Java side runs N of these processes, each parsing sequentially, and the
 * TAC building happens on the Java threads in parallel with the parsing.
 * A sidecar instance is therefore <em>not</em> thread-safe; use
 * {@link ClangSidecarPool}.</p>
 */
public final class ClangSidecar implements AutoCloseable {

    /** Classpath location of the worker script. */
    public static final String WORKER_RESOURCE =
            "/io/github/maijunsec/fathom/clang/sidecar/clang_worker.py";

    private final Process process;
    private final Writer stdin;
    private final BufferedReader stdout;
    private final AtomicInteger requestCounter = new AtomicInteger();
    private final Path stderrFile;
    private volatile boolean closed;

    private ClangSidecar(Process process, Path stderrFile) {
        this.process = process;
        this.stderrFile = stderrFile;
        OutputStream rawIn = process.getOutputStream();
        this.stdin = new OutputStreamWriter(rawIn, StandardCharsets.UTF_8);
        InputStream rawOut = process.getInputStream();
        this.stdout = new BufferedReader(
                new InputStreamReader(rawOut, StandardCharsets.UTF_8));
    }

    /**
     * Start a sidecar.
     *
     * @param python       the Python interpreter to run
     * @param workerScript the worker script on disk
     */
    public static ClangSidecar start(Path python, Path workerScript) {
        ProcessBuilder pb = new ProcessBuilder(
                python.toString(), workerScript.toAbsolutePath().toString());
        pb.redirectErrorStream(false);
        Path stderrFile = null;
        try {
            stderrFile = Files.createTempFile("fathom-clang-sidecar-", ".err");
            pb.redirectError(stderrFile.toFile());
        } catch (IOException ignored) {
            // Stderr redirection is best-effort: without it the worker's
            // stderr would fill the pipe and block the worker.
        }
        Process process;
        try {
            process = pb.start();
        } catch (IOException ex) {
            throw new ClangUnavailableException(
                    "cannot start the Clang sidecar: " + python + " " + workerScript
                            + " (" + ex.getMessage() + ")", ex);
        }
        ClangSidecar sidecar = new ClangSidecar(process, stderrFile);
        // Fail fast: the worker exits with code 3 when it cannot import
        // clang.cindex.  Without this check the first parse would report
        // a confusing "no response" error instead of "libclang missing".
        if (!process.isAlive()) {
            String err = sidecar.readStderr();
            sidecar.close();
            throw new ClangUnavailableException(
                    "the Clang sidecar exited immediately"
                            + (err.isEmpty() ? "" : ": " + err)
                            + "\nInstall the Python libclang binding, e.g."
                            + " `python -m pip install libclang`.");
        }
        return sidecar;
    }

    /** True while the worker process is alive. */
    public boolean isAlive() {
        return !closed && process.isAlive();
    }

    /**
     * Parse one translation unit.
     *
     * @throws ClangSidecarException when the worker reports a failure
     */
    public AstTranslationUnit parse(ClangRequest request) {
        return AstTranslationUnit.fromJson(send(request, false));
    }

    /**
     * R246: parse one translation unit and report the census of the
     * constructs that reached the TAC and the ones that did not.
     *
     * <p>The census walks the cursor tree of the main file a second time,
     * so it is not part of an ordinary translation.</p>
     *
     * @throws ClangSidecarException when the worker reports a failure
     */
    public ClangCensus census(ClangRequest request) {
        JsonObject ast = send(request, true);
        JsonObject census = ast.getAsJsonObject("census");
        return census == null ? ClangCensus.EMPTY : ClangCensus.fromJson(census);
    }

    /**
     * Send one request to the worker and return the AST it answered with.
     *
     * @param census whether the worker should also count the constructs it
     *               looked at (R246)
     */
    private JsonObject send(ClangRequest request, boolean census) {
        if (closed) {
            throw new ClangSidecarException("sidecar is closed");
        }
        int id = requestCounter.incrementAndGet();
        JsonObject payload = new JsonObject();
        payload.addProperty("id", id);
        payload.addProperty("file", request.file());
        payload.addProperty("language", request.language());
        payload.addProperty("census", census);
        com.google.gson.JsonArray args = new com.google.gson.JsonArray();
        request.args().forEach(args::add);
        payload.add("args", args);
        com.google.gson.JsonArray includes = new com.google.gson.JsonArray();
        request.includes().forEach(includes::add);
        payload.add("includes", includes);
        JsonObject defines = new JsonObject();
        request.defines().forEach(defines::addProperty);
        payload.add("defines", defines);

        String response;
        try {
            stdin.write(payload.toString());
            stdin.write('\n');
            stdin.flush();
            response = stdout.readLine();
        } catch (IOException ex) {
            throw new ClangSidecarException(
                    "I/O failure talking to the Clang sidecar for "
                            + request.file() + ": " + ex.getMessage()
                            + stderrSuffix(), ex);
        }
        if (response == null) {
            throw new ClangSidecarException(
                    "the Clang sidecar closed the connection while parsing "
                            + request.file() + stderrSuffix());
        }
        JsonObject obj = JsonParser.parseString(response).getAsJsonObject();
        if (!obj.has("ok") || !obj.get("ok").getAsBoolean()) {
            String error = obj.has("error") ? obj.get("error").getAsString() : "<no message>";
            throw new ClangSidecarException(
                    "the Clang sidecar failed on " + request.file() + ": " + error);
        }
        return obj.getAsJsonObject("ast");
    }

    private String stderrSuffix() {
        String err = readStderr();
        return err.isEmpty() ? "" : " [worker stderr: " + err + "]";
    }

    private String readStderr() {
        if (stderrFile == null) {
            return "";
        }
        try {
            if (!Files.exists(stderrFile)) {
                return "";
            }
            String text = Files.readString(stderrFile, StandardCharsets.UTF_8).trim();
            return text.length() > 2000 ? text.substring(0, 2000) + "..." : text;
        } catch (IOException ex) {
            return "";
        }
    }

    @Override
    public void close() {
        if (closed) {
            return;
        }
        closed = true;
        try {
            stdin.close();
        } catch (IOException ignored) {
            // the process may already be gone
        }
        process.destroy();
        if (stderrFile != null) {
            try {
                Files.deleteIfExists(stderrFile);
            } catch (IOException ignored) {
                // temp file cleanup is best effort
            }
        }
    }

    /**
     * Extract the worker script from the classpath into a temporary file
     * so it can be handed to a Python interpreter.
     *
     * <p>The file is created once per JVM and reused; it is registered
     * for deletion on exit.</p>
     */
    public static Path materializeWorker() {
        try (InputStream in = ClangSidecar.class.getResourceAsStream(WORKER_RESOURCE)) {
            if (in == null) {
                throw new ClangUnavailableException(
                        "the Clang worker script is missing from the classpath: "
                                + WORKER_RESOURCE);
            }
            Path dir = Files.createTempDirectory("fathom-clang-sidecar-");
            dir.toFile().deleteOnExit();
            Path script = dir.resolve("clang_worker.py");
            Files.copy(in, script, StandardCopyOption.REPLACE_EXISTING);
            script.toFile().deleteOnExit();
            return script.toAbsolutePath();
        } catch (IOException ex) {
            throw new ClangUnavailableException(
                    "cannot extract the Clang worker script to a temporary file", ex);
        }
    }
}
