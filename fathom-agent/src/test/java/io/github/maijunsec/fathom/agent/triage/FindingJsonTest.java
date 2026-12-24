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
package io.github.maijunsec.fathom.agent.triage;

import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.reporter.Finding;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/**
 * Confirms the wire DTO {@link FindingJson} round-trips into a
 * {@link Finding} without losing header fields. The IR-side fields
 * (function, atInstruction) are intentionally left null because
 * they cannot be JSON-serialised.
 */
class FindingJsonTest {

    @Test
    void roundTripConvertsToFinding() {
        FindingJson dto = new FindingJson();
        dto.kind            = "BUFFER_OVERFLOW";
        dto.severity        = "HIGH";
        dto.message         = "Array access out of bounds";
        dto.functionName    = "main";
        dto.instruction     = "ArrayLoad $t1, p, i";
        dto.file            = "src/example.c";
        dto.startLine       = 12;
        dto.startColumn     = 5;
        dto.endLine         = 12;
        dto.endColumn       = 17;
        dto.sourcePreview   = "p[argc] = 1;";
        dto.counterexample  = "index=10, size=4";

        Finding f = dto.toFinding();
        assertNotNull(f);
        assertEquals(Finding.Kind.BUFFER_OVERFLOW, f.kind());
        assertEquals(Finding.Severity.HIGH,        f.severity());
        assertEquals("Array access out of bounds", f.message());
        assertNotNull(f.location());
        assertEquals("src/example.c", f.location().file());
        assertEquals(12, f.location().startLine());
        assertEquals(5,  f.location().startColumn());
        assertEquals("index=10, size=4", f.counterexample());
    }
}
