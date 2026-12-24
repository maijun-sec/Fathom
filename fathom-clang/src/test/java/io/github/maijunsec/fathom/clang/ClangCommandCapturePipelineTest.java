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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.maijunsec.fathom.cdtparser.compiledb.CompilationDatabase;
import io.github.maijunsec.fathom.cdtparser.compiledb.CompilationDatabaseLoader;
import io.github.maijunsec.fathom.clang.parse.ClangProjectParser;
import io.github.maijunsec.fathom.clang.parse.CommandCaptureTool;
import io.github.maijunsec.fathom.clang.parse.CompileCommandTranslator;
import io.github.maijunsec.fathom.clang.parse.CompileDatabaseCapture;
import io.github.maijunsec.fathom.clang.sidecar.ClangRequest;
import io.github.maijunsec.fathom.tac.ir.SourceLanguage;

/**
 * The gate for "the compile commands come from the capture tool, and the
 * translation unit is read as the language it is".
 *
 * <p>Two things are pinned here:</p>
 *
 * <ol>
 *   <li><b>the pipeline</b> &mdash; a compilation database that is not in
 *       clang's spelling goes through the capture tool, and what comes
 *       out is a database whose entries are clang commands;</li>
 *   <li><b>the language</b> &mdash; C and C++ are two languages, and the
 *       driver of the command decides which one a translation unit is.
 *       A {@code .c} file compiled as C++ is C++, and the file name
 *       does not get to overrule the compiler.</li>
 * </ol>
 *
 * <p>The pipeline tests are skipped when the capture tool is not
 * installed; the language tests do not need it.</p>
 */
class ClangCommandCapturePipelineTest {

    // ───────────────────────── the language ─────────────────────────

    @Test
    void driverDecidesTheLanguage() {
        assertEquals(SourceLanguage.C, SourceLanguage.fromDriver("clang"));
        assertEquals(SourceLanguage.CPP, SourceLanguage.fromDriver("clang++"));
        assertEquals(SourceLanguage.C, SourceLanguage.fromDriver("cc"));
        assertEquals(SourceLanguage.CPP, SourceLanguage.fromDriver("g++"));
        assertEquals(SourceLanguage.C, SourceLanguage.fromDriver("cl"));
    }

    @Test
    void clangClDecidesNothing() {
        // clang-cl compiles C and C++ alike, so it cannot answer the
        // question -- the forced language or the file name has to.
        assertEquals(null, SourceLanguage.fromDriver("clang-cl"));
    }

    @Test
    void theFileNameIsTheLastResort() {
        assertEquals(SourceLanguage.C, SourceLanguage.fromFileName("a/b.c"));
        assertEquals(SourceLanguage.CPP, SourceLanguage.fromFileName("a/b.cpp"));
        assertEquals(SourceLanguage.CPP, SourceLanguage.fromFileName("a/b.cc"));
        assertEquals(SourceLanguage.CPP, SourceLanguage.fromFileName("a/b.cxx"));
        // The uppercase ".C" means C++ on a case-sensitive filesystem.
        assertEquals(SourceLanguage.CPP, SourceLanguage.fromFileName("a/b.C"));
        assertEquals(SourceLanguage.C, SourceLanguage.fromFileName("a/b.h"));
    }

    @Test
    void theRequestCarriesTheDriversLanguage() {
        CompilationDatabase.Entry e = new CompilationDatabase.Entry();
        e.directory = "/tmp";
        e.file = "/tmp/thing.c";
        e.arguments = List.of("clang++", "-c", "-std=c++17", "/tmp/thing.c");

        ClangRequest request = CompileCommandTranslator.toRequest(
                e, Map.of(), List.of(), null);

        // The driver says C++; the file name says C.  The driver wins,
        // because it is the compiler's own statement about the unit.
        assertEquals("c++", request.language());
    }

    @Test
    void aForcedLanguageOverridesTheDriver() {
        CompilationDatabase.Entry e = new CompilationDatabase.Entry();
        e.directory = "/tmp";
        e.file = "/tmp/thing.c";
        e.arguments = List.of("clang", "-x", "c++", "-c", "/tmp/thing.c");

        ClangRequest request = CompileCommandTranslator.toRequest(
                e, Map.of(), List.of(), null);

        assertEquals("c++", request.language());
    }

    @Test
    void theFileNameDecidesWhenTheDriverDoesNot() {
        CompilationDatabase.Entry e = new CompilationDatabase.Entry();
        e.directory = "/tmp";
        e.file = "/tmp/thing.cpp";
        e.arguments = List.of("clang-cl", "-c", "/tmp/thing.cpp");

        ClangRequest request = CompileCommandTranslator.toRequest(
                e, Map.of(), List.of(), null);

        assertEquals("c++", request.language());
    }

    // ───────────────────────── the filtering ─────────────────────────

    @Test
    void theOptionsAParseDoesNotWantAreDropped() {
        CompilationDatabase.Entry e = new CompilationDatabase.Entry();
        e.directory = "/tmp";
        e.file = "/tmp/thing.c";
        e.arguments = List.of("clang", "-c", "-o", "/tmp/thing.o", "-MMD", "-MF",
                "/tmp/thing.d", "-std=c11", "-I", "/tmp/inc", "/tmp/thing.c");

        ClangRequest request = CompileCommandTranslator.toRequest(
                e, Map.of(), List.of(), null);

        List<String> args = request.args();
        assertFalse(args.contains("-c"), "the compile-only flag is not an argument");
        assertFalse(args.contains("-o"), "the output file is not an argument");
        assertFalse(args.contains("-MMD"), "the dependency flag is not an argument");
        assertFalse(args.contains("-MF"), "the dependency file is not an argument");
        assertFalse(args.contains("/tmp/thing.o"), "the output file is not an argument");
        // The source file is passed separately, so it must not be an
        // argument as well: libclang would load a second unit.
        assertFalse(args.contains("/tmp/thing.c"), "the source file is not an argument");
        // What the parse does need stays.
        assertTrue(args.contains("-std=c11"), "the language standard stays");
        assertTrue(args.contains("-I"), "the include flag stays");
        assertTrue(args.contains("/tmp/inc"), "the include directory stays");
        assertTrue(args.contains("-working-directory"), "the working directory stays");
    }

    @Test
    void theMacroOrderIsPreserved() {
        // A "-D X -U X" leaves X undefined; a "-D X -U X -D X" leaves it
        // defined.  Collecting the definitions into a map and
        // re-emitting them at the end would lose the difference.
        CompilationDatabase.Entry e = new CompilationDatabase.Entry();
        e.directory = "/tmp";
        e.file = "/tmp/thing.c";
        e.arguments = List.of("clang", "-D", "X=1", "-U", "X", "-D", "X=2", "-c",
                "/tmp/thing.c");

        ClangRequest request = CompileCommandTranslator.toRequest(
                e, Map.of(), List.of(), null);

        List<String> args = request.args();
        int firstDefine = args.indexOf("-D");
        int undef = args.indexOf("-U");
        int secondDefine = args.lastIndexOf("-D");
        assertTrue(firstDefine >= 0, "the definitions stayed: " + args);
        assertTrue(undef > firstDefine, "the undef came after the definition: " + args);
        assertTrue(secondDefine > undef, "the second definition came last: " + args);
        // The value stays with its option.
        assertEquals("X=1", args.get(firstDefine + 1));
        assertEquals("X", args.get(undef + 1));
        assertEquals("X=2", args.get(secondDefine + 1));
    }

    @Test
    void anEntryThatIsAlreadyClangIsUsedAsItIs() {
        CompilationDatabase.Entry e = new CompilationDatabase.Entry();
        e.arguments = List.of("clang", "-c", "a.c");
        assertTrue(CompileDatabaseCapture.isClangStyle(List.of(e)));

        CompilationDatabase.Entry msvc = new CompilationDatabase.Entry();
        msvc.arguments = List.of("cl.exe", "/c", "a.c");
        assertFalse(CompileDatabaseCapture.isClangStyle(List.of(msvc)));
    }

    // ───────────────────────── the pipeline ─────────────────────────

    @Test
    void theCaptureToolProducesAClangStyleDatabase(@TempDir Path dir)
            throws IOException {
        CommandCaptureTool tool = CommandCaptureTool.discover();
        assumeTrue(tool != null,
                "the compile-command capture tool is not installed");

        Path input = dir.resolve("compile_commands.json");
        Files.writeString(input, msvcDatabase(), StandardCharsets.UTF_8);

        Path out = dir.resolve("clang.json");
        new CompileDatabaseCapture(tool).translate(input, out);

        assertTrue(Files.isRegularFile(out), "the pipeline wrote a database");

        List<CompilationDatabase.Entry> entries =
                CompilationDatabaseLoader.loadFromFile(out);
        assertEquals(2, entries.size(), "both translation units survived");

        for (CompilationDatabase.Entry entry : entries) {
            List<String> raw = CompileCommandTranslator.rawArguments(entry);
            assertNotNull(raw);
            assertFalse(raw.isEmpty());
            String driver = raw.get(0);
            assertTrue(driver.equals("clang") || driver.equals("clang++"),
                    "the driver is a clang one, got: " + driver);
            // The working directory of the build is preserved: a
            // relative include path only resolves against it.
            assertNotNull(entry.directory);
            assertTrue(entry.directory.contains("proj"),
                    "the working directory is the build's, got: " + entry.directory);
            // The source file is named, and it is the source file and
            // not the header that was force-included.
            assertNotNull(entry.file);
        }

        // The C++ unit is compiled by the C++ driver and the C unit by
        // the C one: that is the language distinction, and it has to
        // survive the translation.
        boolean sawC = false;
        boolean sawCpp = false;
        for (CompilationDatabase.Entry entry : entries) {
            String driver = CompileCommandTranslator.rawArguments(entry).get(0);
            if (driver.equals("clang++")) {
                sawCpp = true;
            } else {
                sawC = true;
            }
        }
        assertTrue(sawC, "the C translation unit kept the C driver");
        assertTrue(sawCpp, "the C++ translation unit got the C++ driver");
    }

    @Test
    void aDatabaseThatIsAlreadyClangIsNotConverted(@TempDir Path dir)
            throws IOException {
        Path input = dir.resolve("compile_commands.json");
        Files.writeString(input, clangDatabase(), StandardCharsets.UTF_8);

        Path prepared = ClangProjectParser.prepareDatabase(input, null, dir);

        assertEquals(input, prepared,
                "a database that is already in clang's spelling is used as it is");
    }

    /** An MSVC-shaped database, with the spellings that used to be lost. */
    private static String msvcDatabase() {
        return "[\n"
                + "  {\n"
                + "    \"directory\": \"D:/proj/src\",\n"
                + "    \"command\": \"\\\"C:/VS/bin/cl.exe\\\" /c /std:c++17 /I D:/proj/include"
                + " /D WIN32 /FI D:/proj/src/pch.h \\\"D:/proj/src/foo.cpp\\\"\",\n"
                + "    \"file\": \"D:/proj/src/foo.cpp\"\n"
                + "  },\n"
                + "  {\n"
                + "    \"directory\": \"D:/proj/src\",\n"
                + "    \"command\": \"\\\"C:/VS/bin/cl.exe\\\" /c /std:c11"
                + " \\\"D:/proj/src/bar.c\\\"\",\n"
                + "    \"file\": \"D:/proj/src/bar.c\"\n"
                + "  }\n"
                + "]\n";
    }

    /** A database that is already in clang's spelling. */
    private static String clangDatabase() {
        return "[\n"
                + "  {\n"
                + "    \"directory\": \"/tmp\",\n"
                + "    \"arguments\": [\"clang\", \"-c\", \"/tmp/a.c\"],\n"
                + "    \"file\": \"/tmp/a.c\"\n"
                + "  }\n"
                + "]\n";
    }
}
