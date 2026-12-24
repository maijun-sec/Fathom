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
package io.github.maijunsec.fathom.clang;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.clang.ast.AstTranslationUnit;
import io.github.maijunsec.fathom.clang.sidecar.ClangPython;
import io.github.maijunsec.fathom.clang.sidecar.ClangRequest;
import io.github.maijunsec.fathom.clang.sidecar.ClangSidecarPool;

/**
 * R616 gate: the sidecar harvests a record layout <em>on demand</em>.
 *
 * <p>The sidecar used to walk the whole translation unit — every
 * declaration of every included header — to collect the layout of every
 * named record.  For a curl translation unit that is 54,234 top-level
 * cursors and 205,100 cursors in total, and the walk cost 45% of the
 * time it took to build the AST.  99.6% of the layouts it collected were
 * never used: the Java side looks a layout up by the name that appears
 * in a type tree, and only 185 of the 43,736 names collected across 40
 * translation units were ever mentioned.</p>
 *
 * <p>The sidecar now collects the layout of a record when the AST
 * mentions it, closed transitively over the record types its fields
 * mention.  These tests pin the two invariants that make that
 * possible:</p>
 *
 * <ol>
 *   <li>every record the main file declares has its layout, so the
 *       Java side can resolve the layout of the enclosing class when it
 *       resolves a field of it;</li>
 *   <li>every layout that <em>is</em> in the table is reachable from
 *       the AST, so the table cannot grow back into a copy of the
 *       translation unit.</li>
 * </ol>
 *
 * <p>The test is skipped (not failed) when no Python with the libclang
 * binding is installed.</p>
 */
class R616RecordHarvestTest {

    private static Path python;
    private static Path sample;

    @BeforeAll
    static void setUp() throws Exception {
        python = ClangPython.discover();
        assumeTrue(python != null,
                "no Python interpreter with the libclang binding is installed");
        assumeTrue(ClangPython.hasLibclang(python),
                "the discovered Python has no clang.cindex module");
        sample = extractSample();
    }

    private static Path extractSample() throws Exception {
        try (InputStream in = R616RecordHarvestTest.class
                .getResourceAsStream("/io/github/maijunsec/fathom/clang/r616_records.c")) {
            assertNotNull(in, "r616_records.c is missing from the test resources");
            Path dir = Files.createTempDirectory("fathom-clang-r616-");
            dir.toFile().deleteOnExit();
            Path file = dir.resolve("r616_records.c");
            Files.copy(in, file);
            file.toFile().deleteOnExit();
            return file;
        }
    }

    private static AstTranslationUnit parse() {
        try (ClangSidecarPool pool = ClangSidecarPool.start(1)) {
            return pool.parse(ClangRequest.of(sample.toAbsolutePath().toString(), "c")
                    .withArgs(List.of("-std=c11")));
        }
    }

    // ------------------------------------------------------------------
    // helpers over the raw AST JSON
    // ------------------------------------------------------------------

    /** The names of the records a type tree mentions. */
    private static Set<String> recordsMentionedBy(JsonElement node, Set<String> out) {
        if (node == null) {
            return out;
        }
        if (node.isJsonObject()) {
            JsonObject obj = node.getAsJsonObject();
            if ("record".equals(str(obj, "t"))) {
                String name = str(obj, "name");
                if (!name.isEmpty()) {
                    out.add(name);
                }
            }
            for (String key : obj.keySet()) {
                recordsMentionedBy(obj.get(key), out);
            }
        } else if (node.isJsonArray()) {
            for (JsonElement item : node.getAsJsonArray()) {
                recordsMentionedBy(item, out);
            }
        }
        return out;
    }

    /** The names of the records and enums the main file declares. */
    private static void declarationsOf(JsonElement node, Set<String> records,
                                       Set<String> enums) {
        if (node == null) {
            return;
        }
        if (node.isJsonObject()) {
            JsonObject obj = node.getAsJsonObject();
            String kind = str(obj, "k");
            if ("Record".equals(kind)) {
                String name = str(obj, "name");
                if (!name.isEmpty()) {
                    records.add(name);
                }
            } else if ("Enum".equals(kind)) {
                String name = str(obj, "name");
                if (!name.isEmpty()) {
                    enums.add(name);
                }
            }
            for (String key : obj.keySet()) {
                declarationsOf(obj.get(key), records, enums);
            }
        } else if (node.isJsonArray()) {
            for (JsonElement item : node.getAsJsonArray()) {
                declarationsOf(item, records, enums);
            }
        }
    }

    private static String str(JsonObject obj, String name) {
        JsonElement e = obj.get(name);
        return (e == null || e.isJsonNull()) ? "" : e.getAsString();
    }

    // ------------------------------------------------------------------
    // the gate
    // ------------------------------------------------------------------

    @Test
    void everyRecordTheMainFileDeclaresHasItsLayout() {
        AstTranslationUnit tu = parse();
        JsonObject ast = tu.toJson();
        JsonObject records = tu.records();

        Set<String> declared = new LinkedHashSet<>();
        Set<String> enums = new LinkedHashSet<>();
        declarationsOf(ast.get("decls"), declared, enums);

        assertTrue(declared.contains("point"), "the sample declares no `point`");
        assertTrue(declared.contains("line"), "the sample declares no `line`");

        for (String name : declared) {
            assertTrue(records.has(name),
                    "the layout of the record `" + name + "` is missing; the table holds "
                            + records.keySet());
        }
    }

    @Test
    void theLayoutHasTheFieldsAndTheSizeOfTheRecord() {
        AstTranslationUnit tu = parse();
        JsonObject records = tu.records();

        JsonObject point = records.getAsJsonObject("point");
        assertNotNull(point, "no layout for `point`");
        assertEquals(8, point.get("size").getAsInt(),
                "`struct point { int x; int y; }` is 8 bytes");
        JsonArray fields = point.getAsJsonArray("fields");
        assertNotNull(fields, "the layout of `point` has no fields");
        assertEquals(2, fields.size(), "the layout of `point` has " + fields.size()
                + " field(s)");
        assertEquals("x", fields.get(0).getAsJsonObject().get("name").getAsString());
        assertEquals("y", fields.get(1).getAsJsonObject().get("name").getAsString());
    }

    @Test
    void aRecordReachedThroughAFieldIsHarvestedToo() {
        AstTranslationUnit tu = parse();
        JsonObject records = tu.records();

        JsonObject line = records.getAsJsonObject("line");
        assertNotNull(line, "no layout for `line`");
        JsonArray fields = line.getAsJsonArray("fields");
        assertNotNull(fields, "the layout of `line` has no fields");
        assertEquals(2, fields.size());

        // The field type of `struct point a` names the record `point`.
        JsonObject fieldType = fields.get(0).getAsJsonObject()
                .getAsJsonObject("type");
        assertEquals("record", str(fieldType, "t"));
        assertEquals("point", str(fieldType, "name"));
        assertTrue(records.has("point"),
                "`point` is only reachable through `line`, and was not harvested");
    }

    @Test
    void everyHarvestedLayoutIsReachableFromTheAst() {
        AstTranslationUnit tu = parse();
        JsonObject ast = tu.toJson();
        JsonObject records = tu.records();

        Set<String> declared = new LinkedHashSet<>();
        Set<String> enums = new LinkedHashSet<>();
        declarationsOf(ast.get("decls"), declared, enums);

        // Everything the AST mentions, plus the records the main file
        // declares, is a root of the reachability walk.
        Set<String> reachable = recordsMentionedBy(ast.get("decls"), new LinkedHashSet<>());
        reachable.addAll(declared);

        // A record's layout names further records through its field
        // types; those have to be harvested as well.
        Deque<String> work = new ArrayDeque<>(reachable);
        while (!work.isEmpty()) {
            String name = work.poll();
            JsonObject layout = records.getAsJsonObject(name);
            if (layout == null) {
                continue;
            }
            for (String nested : recordsMentionedBy(layout.get("fields"),
                    new LinkedHashSet<>())) {
                if (reachable.add(nested)) {
                    work.add(nested);
                }
            }
        }

        List<String> unreachable = new ArrayList<>(records.keySet());
        unreachable.removeAll(reachable);
        assertTrue(unreachable.isEmpty(),
                "the record table holds " + unreachable.size()
                        + " layout(s) the AST never mentions: " + unreachable
                        + " — the table is a copy of the translation unit again");
    }

    @Test
    void theTableHoldsOnlyTheRecordsOfTheAst() {
        AstTranslationUnit tu = parse();
        JsonObject records = tu.records();

        // The sample includes two system headers, which between them
        // declare records of their own.  The table must hold the two
        // records the AST mentions — the old walk collected the system
        // ones as well (twelve entries for this sample).
        assertTrue(records.size() <= 8,
                "the record table holds " + records.size() + " entries; the AST of "
                        + "a file that declares two records must not need more");
    }
}
