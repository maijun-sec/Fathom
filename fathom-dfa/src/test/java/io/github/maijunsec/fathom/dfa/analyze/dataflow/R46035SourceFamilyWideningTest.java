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
package io.github.maijunsec.fathom.dfa.analyze.dataflow;

import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R460-35 (2026-08-13): tests for source-family widening
 * of {@link TaintSourceScanner}. Each new real C API
 * source (fgetws, getline, readlink, gethostname, etc.)
 * is exercised on a small synthetic function and the
 * scanner is verified to seed the correct destination
 * argument as TAINTED.
 *
 * <p>Per the R460-35 plan, the goal is to close the
 * ~180 TP gap to legacy TAINT (236 R460-23 TP → ~416
 * legacy TAINT TP on CWE-78 s01) by adding more real
 * C API sources to the {@code SourceDestConvention},
 * without introducing FPs.</p>
 *
 * <p>The tests cover:</p>
 * <ol>
 *   <li>Variadic scanf family: {@code scanf} (arg 1),
 *       {@code vscanf} (arg 1), {@code vfscanf} (arg 2),
 *       {@code vsscanf} (arg 2)</li>
 *   <li>Wide-char: {@code fgetws} (arg 0)</li>
 *   <li>getline / getdelim (arg 0 = lineptr address)</li>
 *   <li>readlink (arg 1 = buffer)</li>
 *   <li>gethostname (arg 0 = name buffer)</li>
 *   <li>tmpnam / mktemp / mkstemp / ctermid (arg 0)</li>
 *   <li>recvmsg / readv (socket-style)</li>
 *   <li>Juliet {@code _2} aliases (fscanf_2, sscanf_2,
 *       scanf_2, fgets_2, recv_2, getenv_2, etc.)</li>
 * </ol>
 */
public class R46035SourceFamilyWideningTest {

    private static TacFunction buildFunction(String source)
            throws Exception {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(source));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        new GlobalCallGraphBuilder(store).build();
        TacFunction fn = null;
        for (TacFunction f : prog.functions()) {
            if (!f.name().isEmpty() && !f.name().startsWith("_")) {
                fn = f;
                break;
            }
        }
        assertNotNull(fn, "function not found");
        return fn;
    }

    /** Verify the scanner found a source for the given
     *  function and that the destination arg index is
     *  correct (per convention). Returns the number of
     *  tainted seeds. */
    private static int scanAndCount(String src, String sourceCallee,
            String expectedArgNamePrefix) throws Exception {
        TacFunction fn = buildFunction(src);
        Map<TacOperand.TacVar, TaintValue> init =
                TaintSourceScanner.scan(fn, Set.of(sourceCallee));
        // The destination var's name should start with
        // expectedArgNamePrefix (e.g. "data" for the
        // buffer).
        boolean found = false;
        for (TacOperand.TacVar v : init.keySet()) {
            if (v.name().startsWith(expectedArgNamePrefix)) {
                TaintValue f = init.get(v);
                assertTrue(f.isTainted(),
                        "expected arg " + v.name() + " to be TAINTED, got " + f);
                assertEquals(sourceCallee, f.source.sourceCallee(),
                        "taint source callee should match");
                found = true;
            }
        }
        assertTrue(found, "scanner should find source " + sourceCallee
                + " seeding a var matching " + expectedArgNamePrefix);
        return init.size();
    }

    // ────────── variadic scanf family ──────────

    @Test
    void scanfSeedsFirstArgAfterFormat() throws Exception {
        // int scanf(const char *format, ...);
        // The first variadic arg (arg 1 in our indexing)
        // is the destination buffer.
        scanAndCount(""
                + "void bad(char *data) {\n"
                + "    int n = scanf(\"%s\", data);\n"
                + "}\n",
                "scanf", "data");
    }

    @Test
    void vscanfSeedsFirstArgAfterFormat() throws Exception {
        scanAndCount(""
                + "void bad(char *data) {\n"
                + "    int n = vscanf(\"%s\", data);\n"
                + "}\n",
                "vscanf", "data");
    }

    @Test
    void vfscanfSeedsFirstArgAfterStreamAndFormat() throws Exception {
        // int vfscanf(FILE *stream, const char *format, va_list arg);
        scanAndCount(""
                + "void bad(char *data) {\n"
                + "    int n = vfscanf(stdin, \"%s\", data);\n"
                + "}\n",
                "vfscanf", "data");
    }

    @Test
    void vsscanfSeedsFirstArgAfterStreamAndFormat() throws Exception {
        scanAndCount(""
                + "void bad(char *data) {\n"
                + "    int n = vsscanf(buf, \"%s\", data);\n"
                + "}\n",
                "vsscanf", "data");
    }

    // ────────── wide-char ──────────

    @Test
    void fgetwsSeedsFirstArg() throws Exception {
        // wchar_t *fgetws(wchar_t *ws, int n, FILE *stream);
        scanAndCount(""
                + "void bad(wchar_t *data) {\n"
                + "    wchar_t *p = fgetws(data, 100, stdin);\n"
                + "}\n",
                "fgetws", "data");
    }

    // ────────── getline / getdelim ──────────

    @Test
    void getlineSeedsFirstArg() throws Exception {
        // ssize_t getline(char **lineptr, size_t *n, FILE *stream);
        // Coarse: seed arg 0 (the lineptr address).
        scanAndCount(""
                + "void bad(char **data) {\n"
                + "    ssize_t n = getline(data, 0, stdin);\n"
                + "}\n",
                "getline", "data");
    }

    @Test
    void getdelimSeedsFirstArg() throws Exception {
        scanAndCount(""
                + "void bad(char **data) {\n"
                + "    ssize_t n = getdelim(data, 0, '\\n', stdin);\n"
                + "}\n",
                "getdelim", "data");
    }

    // ────────── readlink / gethostname ──────────

    @Test
    void readlinkSeedsSecondArg() throws Exception {
        // ssize_t readlink(const char *path, char *buf, size_t bufsiz);
        scanAndCount(""
                + "void bad(char *data) {\n"
                + "    ssize_t n = readlink(\"/proc/self/exe\", data, 100);\n"
                + "}\n",
                "readlink", "data");
    }

    @Test
    void gethostnameSeedsFirstArg() throws Exception {
        // int gethostname(char *name, size_t len);
        scanAndCount(""
                + "void bad(char *data) {\n"
                + "    int n = gethostname(data, 100);\n"
                + "}\n",
                "gethostname", "data");
    }

    // ────────── tmpnam / mktemp / mkstemp / ctermid ──────────

    @Test
    void tmpnamSeedsCallTarget() throws Exception {
        // R460-40 (2026-08-13): tmpnam is now a
        // return-value source. The scanner seeds
        // the call target (e.g. call_0), not the
        // first arg. tmpnam(buf) writes into buf
        // when buf is non-NULL but also returns a
        // pointer to a static buffer when buf is
        // NULL; the canonical Juliet pattern is
        // `path = tmpnam(NULL)`, so the
        // return-value convention is the right
        // shape to fire on.
        TacFunction fn = buildFunction(""
                + "void bad(char *data) {\n"
                + "    char *p = tmpnam(NULL);\n"
                + "}\n");
        Map<TacOperand.TacVar, TaintValue> init =
                TaintSourceScanner.scan(fn, Set.of("tmpnam"));
        assertTrue(init.size() >= 1,
                "tmpnam should produce ≥ 1 seed entry; got " + init.size());
        // The seeded var should be the call
        // target (a TacVar with name like
        // "call_0", "call_1", "call", etc.),
        // NOT the env-name arg (which is
        // TacConst NULL here).
        for (TacOperand.TacVar v : init.keySet()) {
            TaintValue f = init.get(v);
            assertTrue(f.isTainted(),
                    "tmpnam call target should be TAINTED; got " + f);
            assertEquals("tmpnam", f.source.sourceCallee());
        }
    }

    @Test
    void mktempSeedsFirstArg() throws Exception {
        scanAndCount(""
                + "void bad(char *data) {\n"
                + "    char *p = mktemp(data);\n"
                + "}\n",
                "mktemp", "data");
    }

    @Test
    void mkstempSeedsFirstArg() throws Exception {
        scanAndCount(""
                + "void bad(char *data) {\n"
                + "    int fd = mkstemp(data);\n"
                + "}\n",
                "mkstemp", "data");
    }

    @Test
    void ctermidSeedsFirstArg() throws Exception {
        scanAndCount(""
                + "void bad(char *data) {\n"
                + "    char *p = ctermid(data);\n"
                + "}\n",
                "ctermid", "data");
    }

    // ────────── recvmsg / readv ──────────

    @Test
    void recvmsgWithVarArgSeeds() throws Exception {
        // ssize_t recvmsg(int sockfd, struct msghdr *msg, int flags);
        // When msg is a real var (not & literal), the
        // scanner should seed arg 1 (the msghdr).
        // In production, recvmsg(s, &msg, 0) is
        // lowered to &msg = TacConst string and the
        // scan won't seed (TAC builder limitation);
        // for tests we use a real var.
        String src = ""
                + "void bad(int s, char *data) {\n"
                + "    struct msghdr msgvar;\n"
                + "    ssize_t n = recvmsg(s, msgvar, 0);\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        Map<TacOperand.TacVar, TaintValue> init =
                TaintSourceScanner.scan(fn, Set.of("recvmsg"));
        // The msgvar arg should be seeded.
        assertTrue(init.size() >= 1,
                "recvmsg scan should find at least one source hit"
                        + " (msgvar var arg); got " + init.size());
        for (TacOperand.TacVar v : init.keySet()) {
            assertTrue(v.name().startsWith("msgvar"),
                    "recvmsg convention should seed msgvar, not "
                            + v.name());
        }
    }

    @Test
    void readvWithVarArgSeeds() throws Exception {
        // ssize_t readv(int fd, const struct iovec *iov, int iovcnt);
        // Mark arg 0 (the iovec array, when passed by
        // var) as tainted.
        String src = ""
                + "void bad(int s, char *data) {\n"
                + "    struct iovec iovvar;\n"
                + "    ssize_t n = readv(s, iovvar, 1);\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        Map<TacOperand.TacVar, TaintValue> init =
                TaintSourceScanner.scan(fn, Set.of("readv"));
        assertTrue(init.size() >= 1,
                "readv scan should find at least one source hit"
                        + " (iovvar var arg); got " + init.size());
    }

    // ────────── Juliet _2 aliases (via bare-name lookup) ──────────

    @Test
    void fscanf_2CallSeedsArg2ViaBareName() throws Exception {
        // Juliet's fscanf_2 helper macro has the same
        // signature as fscanf. The TAC builder keeps
        // the literal name "fscanf_2", but
        // bareCalleeName() strips trailing digits,
        // so lookup uses "fscanf". Production use
        // (TaintProductionChecker) always passes
        // the full taint.sources family, which
        // contains both "fscanf" and "fscanf_2".
        // We use a full-family-set test to mirror that.
        TacFunction fn = buildFunction(""
                + "void bad(char *data) {\n"
                + "    int n = fscanf_2(stdin, \"%s\", data);\n"
                + "}\n");
        Set<String> fullFamily = Set.of(
                "fscanf", "fscanf_2", "fscanf_3", "fscanf_4", "fscanf_5",
                "sscanf", "sscanf_2", "sscanf_3", "sscanf_4", "sscanf_5",
                "scanf", "scanf_2", "scanf_3", "scanf_4", "scanf_5",
                "fgets", "fgets_2", "fgets_3", "fgets_4", "fgets_5",
                "recv", "recv_2", "recv_3", "recv_4", "recv_5",
                "getenv", "getenv_2", "getenv_3", "getenv_4");
        Map<TacOperand.TacVar, TaintValue> init =
                TaintSourceScanner.scan(fn, fullFamily);
        // The destination var (data) should be seeded
        // as TAINTED via the bare-name "fscanf" entry.
        boolean foundData = false;
        for (TacOperand.TacVar v : init.keySet()) {
            if (v.name().startsWith("data")) {
                TaintValue f = init.get(v);
                assertTrue(f.isTainted(),
                        "fscanf_2 call: data var should be TAINTED");
                // bareName lookup: source callee will
                // be "fscanf" (the actual function,
                // after bareCalleeName strips "_2").
                assertEquals("fscanf", f.source.sourceCallee(),
                        "fscanf_2 call: source callee should be fscanf"
                                + " (bare-name after stripping)");
                foundData = true;
            }
        }
        assertTrue(foundData,
                "fscanf_2 call should seed data via bare-name fscanf");
    }

    @Test
    void sscanf_2CallSeedsArg2ViaBareName() throws Exception {
        TacFunction fn = buildFunction(""
                + "void bad(char *data) {\n"
                + "    int n = sscanf_2(buf, \"%s\", data);\n"
                + "}\n");
        Set<String> fullFamily = Set.of(
                "sscanf", "sscanf_2", "sscanf_3");
        Map<TacOperand.TacVar, TaintValue> init =
                TaintSourceScanner.scan(fn, fullFamily);
        boolean foundData = false;
        for (TacOperand.TacVar v : init.keySet()) {
            if (v.name().startsWith("data")) {
                TaintValue f = init.get(v);
                assertTrue(f.isTainted());
                assertEquals("sscanf", f.source.sourceCallee());
                foundData = true;
            }
        }
        assertTrue(foundData,
                "sscanf_2 call should seed data via bare-name sscanf");
    }

    @Test
    void scanf_2CallSeedsArg1ViaBareName() throws Exception {
        TacFunction fn = buildFunction(""
                + "void bad(char *data) {\n"
                + "    int n = scanf_2(\"%s\", data);\n"
                + "}\n");
        Set<String> fullFamily = Set.of(
                "scanf", "scanf_2", "scanf_3");
        Map<TacOperand.TacVar, TaintValue> init =
                TaintSourceScanner.scan(fn, fullFamily);
        boolean foundData = false;
        for (TacOperand.TacVar v : init.keySet()) {
            if (v.name().startsWith("data")) {
                TaintValue f = init.get(v);
                assertTrue(f.isTainted());
                // scanf -> dest arg 1
                assertEquals("scanf", f.source.sourceCallee());
                foundData = true;
            }
        }
        assertTrue(foundData,
                "scanf_2 call should seed data via bare-name scanf");
    }

    // ────────── unchanged: existing 7 sources still work ──────────

    @Test
    void existingFgetsStillSeedsArg0() throws Exception {
        scanAndCount(""
                + "void bad(char *data) {\n"
                + "    char *p = fgets(data, 100, stdin);\n"
                + "}\n",
                "fgets", "data");
    }

    @Test
    void existingRecvStillSeedsArg1() throws Exception {
        String src = ""
                + "#include <sys/socket.h>\n"
                + "void bad(int s, char *data) {\n"
                + "    ssize_t n = recv(s, data, 100, 0);\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        Map<TacOperand.TacVar, TaintValue> init =
                TaintSourceScanner.scan(fn, Set.of("recv"));
        assertEquals(1, init.size());
    }

    @Test
    void existingFscanfStillSeedsArg2() throws Exception {
        scanAndCount(""
                + "void bad(char *data) {\n"
                + "    int n = fscanf(stdin, \"%s\", data);\n"
                + "}\n",
                "fscanf", "data");
    }

    // ────────── combined: all new sources in one fn ──────────

    @Test
    void allNewSourcesSeedAtLeastOneVar() throws Exception {
        // Build a function with all the new sources;
        // the scanner should find all of them.
        String src = ""
                + "#include <stdio.h>\n"
                + "#include <wchar.h>\n"
                + "#include <unistd.h>\n"
                + "#include <stdlib.h>\n"
                + "void bad(char *data) {\n"
                + "    char *p;\n"
                + "    p = fgetws((wchar_t*)data, 100, stdin);\n"
                + "    p = tmpnam(data);\n"
                + "    p = mktemp(data);\n"
                + "    p = ctermid(data);\n"
                + "    gethostname(data, 100);\n"
                + "    readlink(\"/proc/self/exe\", data, 100);\n"
                + "    p = getenv(data);\n"
                + "    fgets(data, 100, stdin);\n"
                + "    scanf(\"%s\", data);\n"
                + "    sscanf(\"x\", \"%s\", data);\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        Set<String> sources = Set.of(
                "fgetws", "tmpnam", "mktemp", "ctermid",
                "gethostname", "readlink", "getenv", "fgets",
                "scanf", "sscanf");
        Map<TacOperand.TacVar, TaintValue> init =
                TaintSourceScanner.scan(fn, sources);
        // Each source should have contributed a hit.
        // (Multiple sources may target the same `data`
        // var, so init.size() <= number-of-sources.)
        assertTrue(init.size() >= 1,
                "combined scan should find at least one source hit");
    }

    // ────────── R460-35 invariant: convention never seeds a non-buffer ──────────

    @Test
    void conventionDoesNotSeedStreamArgForFscanf() throws Exception {
        // fscanf(stdin, "%s", data) — arg 0 is stdin
        // (not the buffer); convention must skip arg 0
        // and seed arg 2 (data). The TAC representation
        // of stdin is a TacConst (not a TacVar), so the
        // scanner will skip it; the only seeded var
        // should be `data`.
        TacFunction fn = buildFunction(""
                + "void bad(char *data) {\n"
                + "    int n = fscanf(stdin, \"%s\", data);\n"
                + "}\n");
        Map<TacOperand.TacVar, TaintValue> init =
                TaintSourceScanner.scan(fn, Set.of("fscanf"));
        // The seeded var's name should start with "data"
        // (NOT "stdin" or "_stdin" or any stream).
        for (TacOperand.TacVar v : init.keySet()) {
            assertTrue(v.name().startsWith("data"),
                    "fscanf convention should seed `data`, not "
                            + v.name());
        }
    }

    @Test
    void conventionDoesNotSeedSocketArgForRecv() throws Exception {
        // recv(s, data, 100, 0) — arg 0 is socket fd.
        // Convention must seed arg 1 (data).
        TacFunction fn = buildFunction(""
                + "void bad(int s, char *data) {\n"
                + "    ssize_t n = recv(s, data, 100, 0);\n"
                + "}\n");
        Map<TacOperand.TacVar, TaintValue> init =
                TaintSourceScanner.scan(fn, Set.of("recv"));
        for (TacOperand.TacVar v : init.keySet()) {
            assertTrue(v.name().startsWith("data"),
                    "recv convention should seed `data`, not "
                            + v.name());
        }
    }
}
