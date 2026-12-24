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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
package io.github.maijunsec.fathom.dfa.minicases;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPtrDereferenceChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;

/**
 * R313: the capability matrix, second edition - every vulnerability class
 * against every analysis dimension, with the shapes R301 left out.
 *
 * <p>R301 wrote the first edition of the matrix: six dimensions, a handful
 * of classes, one reporting shape and one quiet shape per cell.  It is a
 * map, and like every map it was only as good as the part of the
 * territory somebody walked.  Three things were missing:</p>
 *
 * <ul>
 *   <li><b>the shapes R301 did not walk.</b>  A taint that travels through
 *       a <em>global</em> is a different shape from one that travels
 *       through a parameter; a double free whose two releases sit in
 *       <em>exclusive branches</em> is not a double free at all.  A
 *       matrix that only knows the parameter shape measures the
 *       parameter shape.</li>
 *   <li><b>the chains.</b>  A wrap-around that becomes a buffer
 *       overflow is two weaknesses in one snippet, and a checker that
 *       only ever sees the first half of the chain reports nothing.</li>
 *   <li><b>the cells nobody filled in.</b>  Null pointer against
 *       points-to, double free against flow sensitivity, integer
 *       overflow against a value that arrives in a struct member -
 *       each of them is a question the engine either answers or does
 *       not, and none of them had an answer written down.</li>
 * </ul>
 *
 * <p>Every cell is one or two translation units, so the whole matrix is
 * a few seconds of engine time.  The quiet half of every cell is the
 * half that matters: a checker that fires on everything passes every
 * reporting shape and is wrong about the whole matrix.</p>
 *
 * <p>The counts in the cells were measured, not guessed - the probe runs
 * every cell and prints what the engine actually does, and the numbers
 * that come back are the numbers that went here.  A cell whose engine is
 * silent on the reporting shape carries
 * {@link MiniCase.Verdict#KNOWN_GAP}, so the gap is a number in the
 * suite summary instead of a hole in a table.</p>
 */
public final class R313MatrixCases {

    /**
     * The shape of one matrix cell.
     *
     * <p>The two counts are nullable: {@code null} means "not measured
     * yet", and a cell that is not measured is not in the suite.  The
     * measurement probe reads the cells through
     * {@link #probeCases()} and prints what the engine actually does,
     * and the numbers that come back are what goes here.</p>
     *
     * <p>The two verdicts are nullable as well.  A null verdict is
     * derived from the count: a reporting shape with no finding is a
     * {@link MiniCase.Verdict#KNOWN_GAP}, and a quiet shape with a
     * finding is a {@link MiniCase.Verdict#KNOWN_FALSE_POSITIVE}.  A
     * cell that means something else - a silence the rule asks for, for
 * * instance - says so explicitly.</p>
     */
    private record Cell(String id, String rule, Class<? extends Checker> checker,
                        String[] reportFiles, String reportFunction,
                        String[] quietFiles,
                        Integer reportCount, Integer quietCount,
                        MiniCase.Verdict reportVerdict, MiniCase.Verdict quietVerdict,
                        boolean probeOnly) { }

    private R313MatrixCases() { }

    /** The cells of the matrix. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // =====================================================
        // CWE-78: taint
        // =====================================================

        // Taint across a translation-unit boundary, through a
        // parameter: the reader lives in another file and writes
        // through the caller's buffer.
        out.add(cell("c78-r313-cross-file-param", "CWE-78", TaintChecker.class,
                unit("a.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "extern int system(const char *cmd);\n"
                + "extern void r313_load_command(char *dst, int sock);\n"
                + "void r313_taint_xfile_param(void) {\n"
                + "  char command[128];\n"
                + "  r313_load_command(command, 3);\n"
                + "  system(command);\n"
                + "}\n",
                "b.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "void r313_load_command(char *dst, int sock) {\n"
                + "  recv(sock, dst, 128, 0);\n"
                + "}\n"),
                "r313_taint_xfile_param",
                unit("a.c",
                "extern int system(const char *cmd);\n"
                + "extern void r313_load_command(char *dst, int sock);\n"
                + "void r313_taint_xfile_param(void) {\n"
                + "  char command[128];\n"
                + "  r313_load_command(command, 3);\n"
                + "  system(command);\n"
                + "}\n",
                "b.c",
                "void r313_load_command(char *dst, int sock) {\n"
                + "  dst[0] = 'l';\n"
                + "  dst[1] = 0;\n"
                + "}\n"),
                1, 0, null, null, false));

        // The same travel, but the carrier is a GLOBAL: one
        // translation unit fills it, another one hands it to the
        // sink.  No parameter carries the fact across the boundary
        // here - the object does.
        out.add(cell("c78-r313-cross-file-global", "CWE-78", TaintChecker.class,
                unit("a.c",
                "extern char r313_command[128];\n"
                + "extern int system(const char *cmd);\n"
                + "void r313_taint_xfile_global(void) {\n"
                + "  system(r313_command);\n"
                + "}\n",
                "b.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "char r313_command[128];\n"
                + "void r313_fill_command(void) {\n"
                + "  recv(0, r313_command, 128, 0);\n"
                + "}\n"),
                "r313_taint_xfile_global",
                unit("a.c",
                "extern char r313_command[128];\n"
                + "extern int system(const char *cmd);\n"
                + "void r313_taint_xfile_global(void) {\n"
                + "  system(r313_command);\n"
                + "}\n",
                "b.c",
                "char r313_command[128];\n"
                + "void r313_fill_command(void) {\n"
                + "  r313_command[0] = 'l';\n"
                + "  r313_command[1] = 0;\n"
                + "}\n"),
                1, 0, null, null, false));

        // The helper RETURNS the tainted object, so the caller never
        // passes a buffer in - the fact has to travel back out of the
        // callee.
        out.add(cell("c78-r313-return-value", "CWE-78", TaintChecker.class,
                unit("a.c",
                "extern int system(const char *cmd);\n"
                + "extern char *r313_read_command(void);\n"
                + "void r313_taint_return_value(void) {\n"
                + "  char *command = r313_read_command();\n"
                + "  system(command);\n"
                + "}\n",
                "b.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "char r313_command[128];\n"
                + "char *r313_read_command(void) {\n"
                + "  recv(0, r313_command, 128, 0);\n"
                + "  return r313_command;\n"
                + "}\n"),
                "r313_taint_return_value",
                unit("a.c",
                "extern int system(const char *cmd);\n"
                + "extern char *r313_read_command(void);\n"
                + "void r313_taint_return_value(void) {\n"
                + "  char *command = r313_read_command();\n"
                + "  system(command);\n"
                + "}\n",
                "b.c",
                "char r313_command[128];\n"
                + "char *r313_read_command(void) {\n"
                + "  r313_command[0] = 'l';\n"
                + "  r313_command[1] = 0;\n"
                + "  return r313_command;\n"
                + "}\n"),
                1, 0, null, null, false));

        // Domain sensitivity: one caller reads the socket, the other
        // uses a literal.  Only the first is a finding.
        out.add(cell("c78-r313-domain", "CWE-78", TaintChecker.class,
                unit("a.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "extern int system(const char *cmd);\n"
                + "void r313_taint_domain_bad(void) {\n"
                + "  char command[128];\n"
                + "  recv(3, command, 128, 0);\n"
                + "  system(command);\n"
                + "}\n"
                + "void r313_taint_domain_good(void) {\n"
                + "  char command[128] = \"ls\";\n"
                + "  system(command);\n"
                + "}\n"),
                "r313_taint_domain_bad",
                unit("a.c",
                "extern int system(const char *cmd);\n"
                + "void r313_taint_domain_bad(void) {\n"
                + "  char command[128] = \"ls\";\n"
                + "  system(command);\n"
                + "}\n"
                + "void r313_taint_domain_good(void) {\n"
                + "  char command[128] = \"ls\";\n"
                + "  system(command);\n"
                + "}\n"),
                1, 0, null, null, false));

        // Points-to: the buffer is reached through a pointer, and the
        // source writes through that pointer.
        out.add(cell("c78-r313-points-to", "CWE-78", TaintChecker.class,
                unit("a.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "extern int system(const char *cmd);\n"
                + "void r313_taint_points_to(void) {\n"
                + "  char command[128];\n"
                + "  char *cursor = command;\n"
                + "  recv(3, cursor, 128, 0);\n"
                + "  system(cursor);\n"
                + "}\n"),
                "r313_taint_points_to",
                unit("a.c",
                "extern int system(const char *cmd);\n"
                + "void r313_taint_points_to(void) {\n"
                + "  char command[128] = \"ls\";\n"
                + "  char *cursor = command;\n"
                + "  system(cursor);\n"
                + "}\n"),
                1, 0, null, null, false));

        // Flow sensitivity: the source runs on one branch, the sink
        // outside it.
        out.add(cell("c78-r313-flow-sensitive", "CWE-78", TaintChecker.class,
                unit("a.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "extern int r313_flag(void);\n"
                + "extern int system(const char *cmd);\n"
                + "void r313_taint_flow(void) {\n"
                + "  char command[128];\n"
                + "  if (r313_flag()) {\n"
                + "    recv(3, command, 128, 0);\n"
                + "  }\n"
                + "  system(command);\n"
                + "}\n"),
                "r313_taint_flow",
                unit("a.c",
                "extern int r313_flag(void);\n"
                + "extern int system(const char *cmd);\n"
                + "void r313_taint_flow(void) {\n"
                + "  char command[128] = \"ls\";\n"
                + "  if (r313_flag()) {\n"
                + "    command[0] = 'l';\n"
                + "  }\n"
                + "  system(command);\n"
                + "}\n"),
                1, 0, null, null, false));

        // =====================================================
        // CWE-119: buffer overflow
        // =====================================================

        // The helper overflows the buffer the CALLER owns, across a
        // translation-unit boundary.
        out.add(cell("c119-r313-cross-file-param", "CWE-119", OutOfBoundsChecker.class,
                unit("a.c",
                "extern void r313_fill_payload(char *dst);\n"
                + "void r313_oob_xfile_param(void) {\n"
                + "  char payload[16];\n"
                + "  r313_fill_payload(payload);\n"
                + "}\n",
                "b.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r313_fill_payload(char *dst) {\n"
                + "  char source[64];\n"
                + "  memcpy(dst, source, 48);\n"
                + "}\n"),
                "r313_oob_xfile_param",
                unit("a.c",
                "extern void r313_fill_payload(char *dst);\n"
                + "void r313_oob_xfile_param(void) {\n"
                + "  char payload[16];\n"
                + "  r313_fill_payload(payload);\n"
                + "}\n",
                "b.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r313_fill_payload(char *dst) {\n"
                + "  char source[64];\n"
                + "  memcpy(dst, source, 8);\n"
                + "}\n"),
                1, 0, null, null, false));

        // The same overflow, but the buffer is a global: one unit
        // owns it, the other one overruns it.
        out.add(cell("c119-r313-cross-file-global", "CWE-119", OutOfBoundsChecker.class,
                unit("a.c",
                "extern char r313_payload[16];\n"
                + "extern void r313_fill_payload(void);\n"
                + "void r313_oob_xfile_global(void) {\n"
                + "  r313_fill_payload();\n"
                + "}\n",
                "b.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "char r313_payload[16];\n"
                + "void r313_fill_payload(void) {\n"
                + "  char source[64];\n"
                + "  memcpy(r313_payload, source, 48);\n"
                + "}\n"),
                "r313_fill_payload",
                unit("a.c",
                "extern char r313_payload[16];\n"
                + "extern void r313_fill_payload(void);\n"
                + "void r313_oob_xfile_global(void) {\n"
                + "  r313_fill_payload();\n"
                + "}\n",
                "b.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "char r313_payload[16];\n"
                + "void r313_fill_payload(void) {\n"
                + "  char source[64];\n"
                + "  memcpy(r313_payload, source, 8);\n"
                + "}\n"),
                1, 0, null, null, false));

        // Domain sensitivity: the same helper, two callers, one of
        // them owns a buffer that is too small.
        out.add(cell("c119-r313-domain", "CWE-119", OutOfBoundsChecker.class,
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "extern void r313_fill_payload(char *dst);\n"
                + "void r313_oob_domain_small(void) {\n"
                + "  char payload[16];\n"
                + "  r313_fill_payload(payload);\n"
                + "}\n"
                + "void r313_oob_domain_large(void) {\n"
                + "  char payload[128];\n"
                + "  r313_fill_payload(payload);\n"
                + "}\n",
                "b.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r313_fill_payload(char *dst) {\n"
                + "  char source[64];\n"
                + "  memcpy(dst, source, 48);\n"
                + "}\n"),
                "r313_oob_domain_small",
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "extern void r313_fill_payload(char *dst);\n"
                + "void r313_oob_domain_small(void) {\n"
                + "  char payload[128];\n"
                + "  r313_fill_payload(payload);\n"
                + "}\n"
                + "void r313_oob_domain_large(void) {\n"
                + "  char payload[128];\n"
                + "  r313_fill_payload(payload);\n"
                + "}\n",
                "b.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r313_fill_payload(char *dst) {\n"
                + "  char source[64];\n"
                + "  memcpy(dst, source, 8);\n"
                + "}\n"),
                1, 0, null, null, false));

        // Points-to: the helper takes the ADDRESS of the caller's
        // pointer and writes through it.
        out.add(cell("c119-r313-points-to", "CWE-119", OutOfBoundsChecker.class,
                unit("a.c",
                "extern void r313_fill_payload(char **dst);\n"
                + "void r313_oob_points_to(void) {\n"
                + "  char payload[16];\n"
                + "  char *cursor = payload;\n"
                + "  r313_fill_payload(&cursor);\n"
                + "}\n",
                "b.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r313_fill_payload(char **dst) {\n"
                + "  char source[64];\n"
                + "  memcpy(*dst, source, 48);\n"
                + "}\n"),
                "r313_oob_points_to",
                unit("a.c",
                "extern void r313_fill_payload(char **dst);\n"
                + "void r313_oob_points_to(void) {\n"
                + "  char payload[16];\n"
                + "  char *cursor = payload;\n"
                + "  r313_fill_payload(&cursor);\n"
                + "}\n",
                "b.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r313_fill_payload(char **dst) {\n"
                + "  char source[64];\n"
                + "  memcpy(*dst, source, 8);\n"
                + "}\n"),
                1, 0, null, null, false));

        // Flow sensitivity: the overflow sits on one branch.
        out.add(cell("c119-r313-flow-sensitive", "CWE-119", OutOfBoundsChecker.class,
                unit("a.c",
                "extern int r313_flag(void);\n"
                + "void r313_oob_flow(void) {\n"
                + "  char payload[16];\n"
                + "  if (r313_flag()) {\n"
                + "    payload[32] = 'x';\n"
                + "  }\n"
                + "}\n"),
                "r313_oob_flow",
                unit("a.c",
                "extern int r313_flag(void);\n"
                + "void r313_oob_flow(void) {\n"
                + "  char payload[16];\n"
                + "  if (r313_flag()) {\n"
                + "    payload[8] = 'x';\n"
                + "  }\n"
                + "}\n"),
                2, 0, null, null, false));

        // The buffer is a MEMBER of a struct, and the struct is
        // passed by address to a helper in another unit.  The place
        // is two steps down: the member of the pointed-to struct.
        out.add(cell("c119-r313-struct-member", "CWE-119", OutOfBoundsChecker.class,
                unit("a.c",
                "struct r313_frame {\n"
                + "  char header[8];\n"
                + "  char body[16];\n"
                + "};\n"
                + "extern void r313_fill_frame(struct r313_frame *frame);\n"
                + "void r313_oob_struct_member(void) {\n"
                + "  struct r313_frame frame;\n"
                + "  r313_fill_frame(&frame);\n"
                + "}\n",
                "b.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "struct r313_frame {\n"
                + "  char header[8];\n"
                + "  char body[16];\n"
                + "};\n"
                + "void r313_fill_frame(struct r313_frame *frame) {\n"
                + "  char source[64];\n"
                + "  memcpy(frame->body, source, 48);\n"
                + "}\n"),
                "r313_fill_frame",
                unit("a.c",
                "struct r313_frame {\n"
                + "  char header[8];\n"
                + "  char body[16];\n"
                + "};\n"
                + "extern void r313_fill_frame(struct r313_frame *frame);\n"
                + "void r313_oob_struct_member(void) {\n"
                + "  struct r313_frame frame;\n"
                + "  r313_fill_frame(&frame);\n"
                + "}\n",
                "b.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "struct r313_frame {\n"
                + "  char header[8];\n"
                + "  char body[16];\n"
                + "};\n"
                + "void r313_fill_frame(struct r313_frame *frame) {\n"
                + "  char source[64];\n"
                + "  memcpy(frame->body, source,  8);\n"
                + "}\n"),
                1, 0, null, null, false));

        // =====================================================
        // CWE-190: integer overflow
        // =====================================================

        // The multiplication happens in another translation unit.
        out.add(cell("c190-r313-cross-file", "CWE-190", IntegerOverflowChecker.class,
                unit("a.c",
                "extern int r313_get_count(void);\n"
                + "extern int r313_total(int count);\n"
                + "void r313_int_xfile(void) {\n"
                + "  int total = r313_total(r313_get_count());\n"
                + "}\n",
                "b.c",
                "int r313_total(int count) {\n"
                + "  return count * 65535;\n"
                + "}\n"),
                "r313_total",
                unit("a.c",
                "extern int r313_get_count(void);\n"
                + "extern int r313_total(int count);\n"
                + "void r313_int_xfile(void) {\n"
                + "  int total = r313_total(r313_get_count());\n"
                + "}\n",
                "b.c",
                "int r313_total(int count) {\n"
                + "  return count + 65535;\n"
                + "}\n"),
                1, 0, null, null, false));

        // Domain sensitivity, with the multiplication in the CALLER:
        // one caller's operand is unknown, the other's is a constant.
        out.add(cell("c190-r313-domain", "CWE-190", IntegerOverflowChecker.class,
                unit("a.c",
                "extern int r313_get_count(void);\n"
                + "void r313_int_domain_bad(void) {\n"
                + "  int count = r313_get_count();\n"
                + "  int total = count * 65535;\n"
                + "}\n"
                + "void r313_int_domain_good(void) {\n"
                + "  int count = 2;\n"
                + "  int total = count * 65535;\n"
                + "}\n"),
                "r313_int_domain_bad",
                unit("a.c",
                "extern int r313_get_count(void);\n"
                + "void r313_int_domain_bad(void) {\n"
                + "  int count = 2;\n"
                + "  int total = count * 65535;\n"
                + "}\n"
                + "void r313_int_domain_good(void) {\n"
                + "  int count = 2;\n"
                + "  int total = count * 65535;\n"
                + "}\n"),
                2, 0, null, null, false));

        // Flow sensitivity: the overflow sits on one branch.
        out.add(cell("c190-r313-flow-sensitive", "CWE-190", IntegerOverflowChecker.class,
                unit("a.c",
                "extern int r313_get_count(void);\n"
                + "extern int r313_flag(void);\n"
                + "void r313_int_flow(void) {\n"
                + "  int count = r313_get_count();\n"
                + "  if (r313_flag()) {\n"
                + "    int total = count * 65535;\n"
                + "  }\n"
                + "}\n"),
                "r313_int_flow",
                unit("a.c",
                "extern int r313_flag(void);\n"
                + "void r313_int_flow(void) {\n"
                + "  if (r313_flag()) {\n"
                + "    int total = 2 * 3;\n"
                + "  }\n"
                + "}\n"),
                2, 0, null, null, false));

        // The operands arrive in STRUCT MEMBERS: another unit fills
        // the struct, this one multiplies.  The value has to travel
        // with the member, not with the variable.
        out.add(cell("c190-r313-struct-member", "CWE-190", IntegerOverflowChecker.class,
                unit("a.c",
                "struct r313_request {\n"
                + "  int count;\n"
                + "  int factor;\n"
                + "};\n"
                + "extern void r313_fill_request(struct r313_request *request);\n"
                + "void r313_int_struct_member(void) {\n"
                + "  struct r313_request request;\n"
                + "  r313_fill_request(&request);\n"
                + "  int total = request.count * request.factor;\n"
                + "}\n",
                "b.c",
                "struct r313_request {\n"
                + "  int count;\n"
                + "  int factor;\n"
                + "};\n"
                + "extern int r313_get_count(void);\n"
                + "void r313_fill_request(struct r313_request *request) {\n"
                + "  request->count = r313_get_count();\n"
                + "  request->factor = 65535;\n"
                + "}\n"),
                "r313_int_struct_member",
                unit("a.c",
                "struct r313_request {\n"
                + "  int count;\n"
                + "  int factor;\n"
                + "};\n"
                + "extern void r313_fill_request(struct r313_request *request);\n"
                + "void r313_int_struct_member(void) {\n"
                + "  struct r313_request request;\n"
                + "  r313_fill_request(&request);\n"
                + "  int total = request.count / request.factor;\n"
                + "}\n",
                "b.c",
                "struct r313_request {\n"
                + "  int count;\n"
                + "  int factor;\n"
                + "};\n"
                + "extern int r313_get_count(void);\n"
                + "void r313_fill_request(struct r313_request *request) {\n"
                + "  request->count = r313_get_count();\n"
                + "  request->factor = 65535;\n"
                + "}\n"),
                2, 0, null, null, false));

        // =====================================================
        // CWE-191: wrap-around
        // =====================================================

        // Unsigned wrap-around is well defined in C, and the engine
        // stays silent on it on purpose (R394).  The cell pins that
        // silence across a translation-unit boundary.
        out.add(cell("c191-r313-unsigned-wrap-cross-file", "CWE-191",
                IntegerOverflowChecker.class,
                unit("a.c",
                "extern unsigned int r313_get_size(void);\n"
                + "extern unsigned int r313_shrink(unsigned int size);\n"
                + "void r313_wrap_xfile(void) {\n"
                + "  unsigned int size = r313_shrink(r313_get_size());\n"
                + "}\n",
                "b.c",
                "unsigned int r313_shrink(unsigned int size) {\n"
                + "  return size - 10;\n"
                + "}\n"),
                null,
                unit("a.c",
                "extern unsigned int r313_get_size(void);\n"
                + "extern unsigned int r313_shrink(unsigned int size);\n"
                + "void r313_wrap_xfile(void) {\n"
                + "  unsigned int size = r313_shrink(r313_get_size());\n"
                + "}\n",
                "b.c",
                "unsigned int r313_shrink(unsigned int size) {\n"
                + "  return size + 10;\n"
                + "}\n"),
                0, 0, MiniCase.Verdict.AS_EXPECTED, null, false));

        // The same, with two callers: one of them wraps, the other
        // does not.  Neither is a defect, because unsigned
        // wrap-around is defined.
        out.add(cell("c191-r313-unsigned-wrap-domain", "CWE-191",
                IntegerOverflowChecker.class,
                unit("a.c",
                "extern unsigned int r313_get_size(void);\n"
                + "extern unsigned int r313_shrink(unsigned int size);\n"
                + "void r313_wrap_domain_small(void) {\n"
                + "  unsigned int size = r313_shrink(r313_get_size());\n"
                + "}\n"
                + "void r313_wrap_domain_large(void) {\n"
                + "  unsigned int size = r313_shrink(1000);\n"
                + "}\n",
                "b.c",
                "unsigned int r313_shrink(unsigned int size) {\n"
                + "  return size - 10;\n"
                + "}\n"),
                null,
                unit("a.c",
                "extern unsigned int r313_get_size(void);\n"
                + "extern unsigned int r313_shrink(unsigned int size);\n"
                + "void r313_wrap_domain_small(void) {\n"
                + "  unsigned int size = r313_shrink(1000);\n"
                + "}\n"
                + "void r313_wrap_domain_large(void) {\n"
                + "  unsigned int size = r313_shrink(1000);\n"
                + "}\n",
                "b.c",
                "unsigned int r313_shrink(unsigned int size) {\n"
                + "  return size + 10;\n"
                + "}\n"),
                0, 0, MiniCase.Verdict.AS_EXPECTED, null, false));

        // The CHAIN: an unsigned wrap-around produces the length that
        // is then used as the size of a copy, so the wrap-around
        // becomes a buffer overflow.  Two weaknesses, one snippet.
        out.add(cell("c191-r313-wrap-to-overflow", "CWE-191", OutOfBoundsChecker.class,
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r313_wrap_to_oob(void) {\n"
                + "  char payload[16];\n"
                + "  unsigned int length = 4;\n"
                + "  memcpy(payload, \"0123456789abcdef\", length - 6);\n"
                + "}\n"),
                "r313_wrap_to_oob",
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r313_wrap_to_oob(void) {\n"
                + "  char payload[16];\n"
                + "  unsigned int length = 64;\n"
                + "  memcpy(payload, \"0123456789abcdef\", length - 58);\n"
                + "}\n"),
                1, 0, null, null, false));

        // =====================================================
        // CWE-476: null pointer dereference
        // =====================================================

        // The null comes from another translation unit.
        // R328: the defect is reported ONCE, by the caller - it owns
        // the fact (the pointer is null because of what the caller
        // did).  Before this round the caller and the callee each
        // reported it, and the count was pinned at 2.
        out.add(cell("c476-r313-cross-file", "CWE-476", NullPtrDereferenceChecker.class,
                unit("a.c",
                "extern void r313_touch(char *cursor);\n"
                + "void r313_null_xfile(void) {\n"
                + "  char *cursor = 0;\n"
                + "  r313_touch(cursor);\n"
                + "}\n",
                "b.c",
                "void r313_touch(char *cursor) {\n"
                + "  *cursor = 'x';\n"
                + "}\n"),
                "r313_null_xfile",
                unit("a.c",
                "extern void r313_touch(char *cursor);\n"
                + "void r313_null_xfile(void) {\n"
                + "  char buffer[8];\n"
                + "  char *cursor = buffer;\n"
                + "  r313_touch(cursor);\n"
                + "}\n",
                "b.c",
                "void r313_touch(char *cursor) {\n"
                + "  *cursor = 'x';\n"
                + "}\n"),
                1, 0, null, null, false));

        // Domain sensitivity: one caller passes a null, the other a
        // live buffer.
        // R328: the defect is reported ONCE, by the caller - it owns
        // the fact (the pointer is null because of what the caller
        // did).  Before this round the caller and the callee each
        // reported it, and the count was pinned at 2.
        out.add(cell("c476-r313-domain", "CWE-476", NullPtrDereferenceChecker.class,
                unit("a.c",
                "extern void r313_touch(char *cursor);\n"
                + "void r313_null_domain_bad(void) {\n"
                + "  char *cursor = 0;\n"
                + "  r313_touch(cursor);\n"
                + "}\n"
                + "void r313_null_domain_good(void) {\n"
                + "  char buffer[8];\n"
                + "  char *cursor = buffer;\n"
                + "  r313_touch(cursor);\n"
                + "}\n",
                "b.c",
                "void r313_touch(char *cursor) {\n"
                + "  *cursor = 'x';\n"
                + "}\n"),
                "r313_null_domain_bad",
                unit("a.c",
                "extern void r313_touch(char *cursor);\n"
                + "void r313_null_domain_good(void) {\n"
                + "  char buffer[8];\n"
                + "  char *cursor = buffer;\n"
                + "  r313_touch(cursor);\n"
                + "}\n",
                "b.c",
                "void r313_touch(char *cursor) {\n"
                + "  *cursor = 'x';\n"
                + "}\n"),
                1, 0, null, null, false));

        // Points-to: the null lives in a POINTER TO POINTER, and the
        // helper dereferences it twice down.
        out.add(cell("c476-r313-points-to", "CWE-476", NullPtrDereferenceChecker.class,
                unit("a.c",
                "extern void r313_touch(char **holder);\n"
                + "void r313_null_points_to(void) {\n"
                + "  char *cursor = 0;\n"
                + "  r313_touch(&cursor);\n"
                + "}\n",
                "b.c",
                "void r313_touch(char **holder) {\n"
                + "  **holder = 'x';\n"
                + "}\n"),
                "r313_touch",
                unit("a.c",
                "extern void r313_touch(char **holder);\n"
                + "void r313_null_points_to(void) {\n"
                + "  char buffer[8];\n"
                + "  char *cursor = buffer;\n"
                + "  r313_touch(&cursor);\n"
                + "}\n",
                "b.c",
                "void r313_touch(char **holder) {\n"
                + "  **holder = 'x';\n"
                + "}\n"),
                1, 0, null, null, false));

        // The null comes out of a RETURN VALUE: the callee hands back
        // a null pointer and the caller dereferences it.
        out.add(cell("c476-r313-return-value", "CWE-476", NullPtrDereferenceChecker.class,
                unit("a.c",
                "extern char *r313_lookup(int id);\n"
                + "void r313_null_return(void) {\n"
                + "  char *found = r313_lookup(7);\n"
                + "  *found = 'x';\n"
                + "}\n",
                "b.c",
                "char *r313_lookup(int id) {\n"
                + "  if (id < 0) {\n"
                + "    return 0;\n"
                + "  }\n"
                + "  return 0;\n"
                + "}\n"),
                "r313_null_return",
                unit("a.c",
                "extern char *r313_lookup(int id);\n"
                + "void r313_null_return(void) {\n"
                + "  char *found = r313_lookup(7);\n"
                + "  *found = 'x';\n"
                + "}\n",
                "b.c",
                "char r313_storage[8];\n"
                + "char *r313_lookup(int id) {\n"
                + "  return r313_storage;\n"
                + "}\n"),
                1, 0, null, null, false));

        // Flow sensitivity: the dereference sits on one branch.
        out.add(cell("c476-r313-flow-sensitive", "CWE-476", NullPtrDereferenceChecker.class,
                unit("a.c",
                "extern int r313_flag(void);\n"
                + "void r313_null_flow(void) {\n"
                + "  char *cursor = 0;\n"
                + "  if (r313_flag()) {\n"
                + "    *cursor = 'x';\n"
                + "  }\n"
                + "}\n"),
                "r313_null_flow",
                unit("a.c",
                "extern int r313_flag(void);\n"
                + "void r313_null_flow(void) {\n"
                + "  char buffer[8];\n"
                + "  char *cursor = buffer;\n"
                + "  if (r313_flag()) {\n"
                + "    *cursor = 'x';\n"
                + "  }\n"
                + "}\n"),
                1, 0, null, null, false));

        // =====================================================
        // CWE-415: double free
        // =====================================================

        // The two releases sit in two translation units.
        out.add(cell("c415-r313-cross-file", "CWE-415", DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void r313_release(void *pointer);\n"
                + "void r313_df_xfile(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  r313_release(block);\n"
                + "  r313_release(block);\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "void r313_release(void *pointer) {\n"
                + "  free(pointer);\n"
                + "}\n"),
                "r313_df_xfile",
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void r313_release(void *pointer);\n"
                + "void r313_df_xfile(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  r313_release(block);\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "void r313_release(void *pointer) {\n"
                + "  free(pointer);\n"
                + "}\n"),
                1, 0, null, null, false));

        // Domain sensitivity: one caller releases twice, the other one
        // releases once.
        out.add(cell("c415-r313-domain", "CWE-415", DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void r313_release(void *pointer);\n"
                + "void r313_df_domain_bad(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  r313_release(block);\n"
                + "  r313_release(block);\n"
                + "}\n"
                + "void r313_df_domain_good(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  r313_release(block);\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "void r313_release(void *pointer) {\n"
                + "  free(pointer);\n"
                + "}\n"),
                "r313_df_domain_bad",
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void r313_release(void *pointer);\n"
                + "void r313_df_domain_bad(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  r313_release(block);\n"
                + "}\n"
                + "void r313_df_domain_good(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  r313_release(block);\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "void r313_release(void *pointer) {\n"
                + "  free(pointer);\n"
                + "}\n"),
                1, 0, null, null, false));

        // Points-to: the release happens inside the helper, through the
        // caller's pointer, and the caller releases the same object
        // again.
        out.add(cell("c415-r313-points-to", "CWE-415", DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "extern void r313_release(void **holder);\n"
                + "void r313_df_points_to(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  r313_release(&block);\n"
                + "  free(block);\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "void r313_release(void **holder) {\n"
                + "  free(*holder);\n"
                + "}\n"),
                "r313_df_points_to",
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "extern void r313_release(void **holder);\n"
                + "void r313_df_points_to(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  r313_release(&block);\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "void r313_release(void **holder) {\n"
                + "  free(*holder);\n"
                + "}\n"),
                1, 0, null, null, false));

        // Flow sensitivity: the double release sits on one branch.
        out.add(cell("c415-r313-flow-sensitive", "CWE-415", DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "extern int r313_flag(void);\n"
                + "void r313_df_flow(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  if (r313_flag()) {\n"
                + "    free(block);\n"
                + "    free(block);\n"
                + "  }\n"
                + "}\n"),
                "r313_df_flow",
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "extern int r313_flag(void);\n"
                + "void r313_df_flow(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  if (r313_flag()) {\n"
                + "    free(block);\n"
                + "  }\n"
                + "}\n"),
                1, 0, null, null, false));

        // The two releases sit in EXCLUSIVE branches: only one of
        // them ever runs, so this is not a double free.  A checker
        // that cannot tell the branches apart fires here.
        out.add(cell("c415-r313-exclusive-branches", "CWE-415", DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "extern int r313_flag(void);\n"
                + "void r313_df_exclusive(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  if (r313_flag()) {\n"
                + "    free(block);\n"
                + "  } else {\n"
                + "    free(block);\n"
                + "  }\n"
                + "}\n"),
                null,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "extern int r313_flag(void);\n"
                + "void r313_df_exclusive(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  if (r313_flag()) {\n"
                + "    free(block);\n"
                + "  }\n"
                + "}\n"),
                0, 0, MiniCase.Verdict.AS_EXPECTED, null, false));

        // The two releases sit in two translation units and the
        // released object is a GLOBAL.
        out.add(cell("c415-r313-cross-file-global", "CWE-415", DoubleFreeChecker.class,
                unit("a.c",
                "extern void *r313_block;\n"
                + "extern void free(void *pointer);\n"
                + "void r313_df_xfile_global(void) {\n"
                + "  free(r313_block);\n"
                + "}\n",
                "b.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "void *r313_block;\n"
                + "void r313_alloc_global(void) {\n"
                + "  r313_block = malloc(64);\n"
                + "  free(r313_block);\n"
                + "}\n"),
                // R315: the finding lands on the SECOND release, and
                // the second one is the release of the inherited
                // object - the other function released a block it
                // allocated itself, and that is a different object.
                "r313_df_xfile_global",
                unit("a.c",
                "extern void *r313_block;\n"
                + "void r313_df_xfile_global(void) {\n"
                + "  if (r313_block != 0) {\n"
                + "    r313_block = 0;\n"
                + "  }\n"
                + "}\n",
                "b.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "void *r313_block;\n"
                + "void r313_alloc_global(void) {\n"
                + "  r313_block = malloc(64);\n"
                + "  free(r313_block);\n"
                + "}\n"),
                1, 0, null, null, false));

        // =====================================================
        // Diagnostics: shapes that tell a gap apart from a mistake.
        // They never enter the suite - the probe prints them and the
        // numbers decide which cell is the real one.
        // =====================================================

        // A copy whose size is a plain constant: the baseline the
        // wrap-around chain is compared against.
        out.add(diag("diag-memcpy-constant", OutOfBoundsChecker.class,
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r313_diag_memcpy_const(void) {\n"
                + "  char payload[16];\n"
                + "  memcpy(payload, \"0123456789abcdef\", 48);\n"
                + "}\n"),
                null));

        // The same copy, with the size in a local variable: is the
        // value carried?
        out.add(diag("diag-memcpy-local-variable", OutOfBoundsChecker.class,
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r313_diag_memcpy_local(void) {\n"
                + "  char payload[16];\n"
                + "  unsigned int length = 48;\n"
                + "  memcpy(payload, \"0123456789abcdef\", length);\n"
                + "}\n"),
                null));

        // The size is a literal expression - is it folded?
        out.add(diag("diag-memcpy-literal-expression", OutOfBoundsChecker.class,
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r313_diag_memcpy_expr(void) {\n"
                + "  char payload[16];\n"
                + "  memcpy(payload, \"0123456789abcdef\", 4 - 6);\n"
                + "}\n"),
                null));

        // Two releases of the same object, both inside the callee.
        out.add(diag("diag-double-free-inside-callee", DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "extern void r313_release(void **holder);\n"
                + "void r313_diag_df_callee(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  r313_release(&block);\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "void r313_release(void **holder) {\n"
                + "  free(*holder);\n"
                + "  free(*holder);\n"
                + "}\n"),
                null));

        // The struct member quiet half, second spelling: the values
        // are small and known, but the engine does not track member
        // constants.
        out.add(diag("diag-struct-member-known-values", IntegerOverflowChecker.class,
                unit("a.c",
                "struct r313_request {\n"
                + "  int count;\n"
                + "  int factor;\n"
                + "};\n"
                + "extern void r313_fill_request(struct r313_request *request);\n"
                + "void r313_diag_member_known(void) {\n"
                + "  struct r313_request request;\n"
                + "  r313_fill_request(&request);\n"
                + "  int total = request.count * request.factor;\n"
                + "}\n",
                "b.c",
                "struct r313_request {\n"
                + "  int count;\n"
                + "  int factor;\n"
                + "};\n"
                + "void r313_fill_request(struct r313_request *request) {\n"
                + "  request->count = 2;\n"
                + "  request->factor = 2;\n"
                + "}\n"),
                null));

        return out;
    }

    /**
     * The measured cases of the matrix.
     *
     * <p>Only the cells whose counts have been measured are in the
     * suite; a cell that is still unmeasured is not a fact yet, and a
     * suite that guesses is a suite that lies.</p>
     */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            if (c.probeOnly() || c.reportCount() == null || c.quietCount() == null) {
                continue;
            }
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    c.rule(), c.checker())
                    .expect(c.reportCount())
                    .verdict(c.reportVerdict() == null
                            ? derivedVerdict(c.reportCount(), true) : c.reportVerdict());
            if (c.reportFunction() != null) {
                report.function(c.reportFunction());
            }
            for (String[] f : filesOf(c.reportFiles())) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(c.quietCount())
                    .verdict(c.quietVerdict() == null
                            ? derivedVerdict(c.quietCount(), false) : c.quietVerdict());
            for (String[] f : filesOf(c.quietFiles())) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }

    /**
     * Every cell, with the count it would have to have set to zero.
     *
     * <p>The measurement probe runs these and prints what the engine
     * actually produces, so the numbers in {@link #all()} are measured
     * rather than guessed.  The expectation carried by a probe case is
     * never asserted - the probe prints the actual count next to it.</p>
     */
    public static List<MiniCase> probeCases() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    c.rule(), c.checker())
                    .expect(0);
            for (String[] f : filesOf(c.reportFiles())) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(0);
            for (String[] f : filesOf(c.quietFiles())) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }

    /**
     * The verdict a count implies when the cell does not say.
     *
     * <p>A reporting shape with no finding is a gap the rule has to
     * close; a quiet shape with a finding is a false positive the rule
     * must not produce.</p>
     */
    private static MiniCase.Verdict derivedVerdict(int count, boolean reporting) {
        if (reporting) {
            return count == 0 ? MiniCase.Verdict.KNOWN_GAP : MiniCase.Verdict.AS_EXPECTED;
        }
        return count > 0 ? MiniCase.Verdict.KNOWN_FALSE_POSITIVE : MiniCase.Verdict.AS_EXPECTED;
    }

    /** One cell of the matrix. */
    private static Cell cell(String id, String rule, Class<? extends Checker> checker,
                             String[] reportFiles, String reportFunction,
                             String[] quietFiles,
                             Integer reportCount, Integer quietCount,
                             MiniCase.Verdict reportVerdict, MiniCase.Verdict quietVerdict,
                             boolean probeOnly) {
        return new Cell(id, rule, checker, reportFiles, reportFunction, quietFiles,
                reportCount, quietCount, reportVerdict, quietVerdict, probeOnly);
    }

    /**
     * A diagnostic shape: it never enters the suite, it only tells the
     * probe what to measure.
     */
    private static Cell diag(String id, Class<? extends Checker> checker,
                             String[] files, String reportFunction) {
        return new Cell(id, "DIAG", checker, files, reportFunction, files,
                null, null, null, null, true);
    }

    /**
     * The files of a case: the name and the source of each, in pairs.
     *
     * <p>The flat shape keeps the call sites readable - a case with two
     * translation units is one call with four arguments, not two calls
     * with a helper in between.</p>
     */
    private static String[] unit(String... parts) {
        return parts;
    }

    /** Splits the flat list into the name/source pairs the builder takes. */
    private static String[][] filesOf(String[] flat) {
        String[][] out = new String[flat.length / 2][];
        for (int i = 0; i < out.length; i++) {
            out[i] = new String[] {flat[2 * i], flat[2 * i + 1]};
        }
        return out;
    }
}
