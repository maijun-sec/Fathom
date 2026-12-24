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
package io.github.maijunsec.fathom.dfa.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

public class DiskBackedGlobalTACStoreTest {

    @TempDir Path tempDir;

    private static io.github.maijunsec.fathom.tac.ir.TacProgram parse(String src) {
        return new TacBuilder().build(TacDemo.parse(src));
    }

    @Test
    void persistsAndReloadsAcrossInstances() throws Exception {
        Path root = tempDir.resolve("store1");
        GlobalFunctionId id = new GlobalFunctionId("file:test.c", "f");
        {
            try (DiskBackedGlobalTACStore s = new DiskBackedGlobalTACStore(root)) {
                s.register(parse("int f(int x) { return x + 1; }" + System.lineSeparator()), "test.c");
            }
            assertTrue(Files.exists(root.resolve("index.idx")));
        }
        try (DiskBackedGlobalTACStore s = new DiskBackedGlobalTACStore(root)) {
            assertEquals(1, s.allFunctionIds().size());
            TacFunction fn = s.function(id).orElseThrow();
            assertEquals("f", fn.name());
            assertEquals(1, fn.parameters().size());
        }
    }

    @Test
    void multipleTUsAccumulate() throws Exception {
        Path root = tempDir.resolve("store2");
        try (DiskBackedGlobalTACStore s = new DiskBackedGlobalTACStore(root)) {
            s.register(parse("int a() { return 1; }" + System.lineSeparator()), "a.c");
            s.register(parse("int b() { return 2; }" + System.lineSeparator()), "b.c");
            s.register(parse("int c() { return 3; }" + System.lineSeparator()), "c.c");
            assertEquals(3, s.allFunctionIds().size());
            assertTrue(s.diskBytes() > 0);
        }
    }

    @Test
    void catalogContainsAllFunctions() throws Exception {
        Path root = tempDir.resolve("store3");
        try (DiskBackedGlobalTACStore s = new DiskBackedGlobalTACStore(root)) {
            s.register(parse("int foo() { return 1; }" + System.lineSeparator()), "x.c");
            s.register(parse("int bar() { return 2; }" + System.lineSeparator()), "x.c");
            assertNotNull(s.catalog());
            assertEquals(2, s.catalog().allFunctions().size());
        }
    }

    /**
     * A cache artifact this build cannot read must be a miss, not a
     * fatal error: a scan that trips over a stale artifact from an
     * earlier build has to keep going and rebuild it.
     */
    @Test
    void unreadableArtifactIsAMissAndIsDropped() throws Exception {
        Path root = tempDir.resolve("store4");
        try (DiskBackedGlobalTACStore s = new DiskBackedGlobalTACStore(root)) {
            s.register(parse("int f(int x) { return x + 1; }" + System.lineSeparator()), "test.c");
        }
        // Corrupt every TU artifact: the bytes are no longer a
        // serialized TacProgram.
        Path[] artifacts;
        try (var stream = Files.list(root)) {
            artifacts = stream.filter(p -> p.getFileName().toString().endsWith(".tacb"))
                    .toArray(Path[]::new);
        }
        assertTrue(artifacts.length > 0, "expected at least one TU artifact");
        for (Path artifact : artifacts) {
            Files.write(artifact, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 });
        }

        try (DiskBackedGlobalTACStore s = new DiskBackedGlobalTACStore(root)) {
            // No exception, and the store does not advertise the
            // functions it cannot load: the load attempt is what
            // drops the unreadable artifact and its index rows.
            assertTrue(s.allTUs().isEmpty());
            assertEquals(0, s.allFunctionIds().size());
            assertTrue(s.function(new GlobalFunctionId("file:test.c", "f")).isEmpty());
        }
        // The unusable artifacts are gone, so the next run starts clean.
        try (var stream = Files.list(root)) {
            assertEquals(0, stream.filter(p -> p.getFileName().toString().endsWith(".tacb")).count());
        }
    }
}