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
package io.github.maijunsec.fathom.tac.preprocess;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.maijunsec.fathom.cdtparser.preprocess.HeaderMacroExtractor;

/**
 * R28 tests for the header macro extractor.
 */
class HeaderMacroExtractorTest {

    @Test
    void extractFromFile(@TempDir Path tmp) throws IOException {
        Path h = tmp.resolve("config.h");
        Files.writeString(h,
                "#ifndef CONFIG_H\n"
              + "#define CONFIG_H\n"
              + "#define VERSION \"1.2.3\"\n"
              + "#define MAX_CONN 100\n"
              + "#endif\n");
        HeaderMacroExtractor ex = new HeaderMacroExtractor();
        Map<String, String> r = ex.extractFromFile(h);
        assertEquals("\"1.2.3\"", r.get("VERSION"));
        assertEquals("100", r.get("MAX_CONN"));
        // R618: `#define CONFIG_H` with no body IS a definition - it
        // expands to nothing.  The extractor used to drop it, which made
        // `#ifdef CONFIG_H` false for the parser even though the header
        // defines it, so an include guard did not actually guard.
        assertTrue(r.containsKey("CONFIG_H"),
                "an empty-body macro is still a defined macro");
        assertEquals("", r.get("CONFIG_H"));
    }

    @Test
    void extractFromDirectoryRecursively(@TempDir Path tmp) throws IOException {
        Path inc = tmp.resolve("include");
        Files.createDirectories(inc.resolve("sub"));
        Files.writeString(inc.resolve("a.h"),
                "#define A 1\n");
        Files.writeString(inc.resolve("b.hpp"),
                "#define B 2\n");
        Files.writeString(inc.resolve("sub/c.h"),
                "#define C 3\n");
        // non-header suffix
        Files.writeString(inc.resolve("readme.txt"),
                "#define IGNORED 999\n");
        HeaderMacroExtractor ex = new HeaderMacroExtractor();
        Map<String, String> r = ex.extractFromDirectory(inc);
        assertEquals("1", r.get("A"));
        assertEquals("2", r.get("B"));
        assertEquals("3", r.get("C"));
        assertNull(r.get("IGNORED"));
    }

    @Test
    void extractRespectsFileSizeLimit(@TempDir Path tmp) throws IOException {
        Path big = tmp.resolve("big.h");
        // Generate 300KB of content, exceeding the 256KB default cap
        StringBuilder sb = new StringBuilder("#define SMALL 1\n");
        // 30000 lines x ~17 chars ~= 510KB (ensure > 256KB)
        for (int i = 0; i < 30000; i++) sb.append("// padding line\n");
        Files.writeString(big, sb.toString());
        HeaderMacroExtractor ex = new HeaderMacroExtractor();
        Map<String, String> r = ex.extractFromFile(big);
        assertTrue(r.isEmpty(), "should skip oversize file; size="
                + java.nio.file.Files.size(big));
    }

    @Test
    void extractNonExistentReturnsEmpty() {
        HeaderMacroExtractor ex = new HeaderMacroExtractor();
        assertTrue(ex.extractFromFile(Path.of("/nonexistent/path/foo.h")).isEmpty());
        assertTrue(ex.extractFromDirectory(Path.of("/nonexistent/path")).isEmpty());
    }

    @Test
    void mergeIntoOverwrites(@TempDir Path tmp) throws IOException {
        Path inc = tmp.resolve("include");
        Files.createDirectories(inc);
        Files.writeString(inc.resolve("o.h"), "#define X 99\n");
        HeaderMacroExtractor ex = new HeaderMacroExtractor();
        Map<String, String> base = Map.of("X", "0", "Y", "1");
        // overwrite=true
        Map<String, String> merged = ex.mergeInto(inc, base, true);
        assertEquals("99", merged.get("X"));
        assertEquals("1", merged.get("Y"));
        // overwrite=false
        Map<String, String> merged2 = ex.mergeInto(inc, base, false);
        assertEquals("0", merged2.get("X"));
        assertEquals("1", merged2.get("Y"));
    }
}
